//! Builds and owns the single [`iroh::Endpoint`] for an irohnet instance.
//!
//! Uses `presets::Minimal` (no n0 DNS/pkarr discovery), `RelayMode::Custom`
//! when `relay_urls` is non-empty or `RelayMode::Disabled` when empty, an
//! in-memory [`MemoryLookup`] seeded from configured peers and relay URLs,
//! tight QUIC stream concurrency limits, and the [`PeerAllowlist`] hook.

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use anyhow::{Context as _, ensure};
use arc_swap::ArcSwap;
use cidr::IpCidr;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayProtocolVersion,
    RelayUrl, SecretKey, TransportAddr,
    address_lookup::memory::MemoryLookup,
    endpoint::{QuicTransportConfig, VarInt, presets},
};

use crate::{PEER_ALPN, admission::PeerAllowlist, path_selector::MeshPathSelector};

/// Peer tunnels never accept bidirectional QUIC streams.
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 0;

/// Only one unidirectional fallback stream per direction is needed; allow 2 to
/// tolerate stream teardown/reopen overlap without allowing stream floods.
const MAX_CONCURRENT_UNI_STREAMS: u32 = 2;

/// Static addressing hint for one configured peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHint {
    pub id: EndpointId,
    pub direct_addrs: Vec<SocketAddr>,
}

/// Configuration for building an [`IrohEndpoint`].
pub struct IrohEndpointConfig {
    pub secret_key: SecretKey,
    /// Mesh relay URLs. Empty selects [`RelayMode::Disabled`]; non-empty
    /// selects [`RelayMode::Custom`]. Default n0 relays are never enabled.
    pub relay_urls: Vec<RelayUrl>,
    /// Allowed peers and their optional direct UDP socket addresses.
    pub peers: Vec<PeerHint>,
    /// Optional fixed local UDP bind address (defaults to ephemeral port 0).
    pub bind_addr: Option<SocketAddr>,
    /// Disable IP/UDP transports (relay-only mode).
    pub disable_ip_transports: bool,
    /// Require relay protocol v3 (`iroh-relay` 1.6.0+ with configured
    /// `relay_urls`), preventing relay-to-relay handshake replay attacks.
    pub require_relay_v3: bool,
    /// Virtual IPv4/IPv6 subnets (such as the mesh TUN CIDR and coexisting VPN
    /// ranges like Tailscale) that iroh must never select as direct underlay paths.
    pub excluded_cidrs: Vec<IpCidr>,
    /// Additional ALPNs accepted alongside [`PEER_ALPN`] (used in M4 for bundle sync).
    pub extra_alpns: Vec<Vec<u8>>,
}

impl std::fmt::Debug for IrohEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohEndpointConfig")
            .field("endpoint_id", &self.secret_key.public().to_string())
            .field("relay_urls", &self.relay_urls)
            .field("peers", &self.peers)
            .field("bind_addr", &self.bind_addr)
            .field("disable_ip_transports", &self.disable_ip_transports)
            .field("require_relay_v3", &self.require_relay_v3)
            .field("excluded_cidrs", &self.excluded_cidrs)
            .field("extra_alpns_count", &self.extra_alpns.len())
            .finish()
    }
}

/// Owned handle to one instance's iroh endpoint, its in-memory address lookup,
/// and its peer admission allowlist.
#[derive(Debug, Clone)]
pub struct IrohEndpoint {
    endpoint: Endpoint,
    lookup: MemoryLookup,
    allowlist: PeerAllowlist,
    relay_urls: Arc<Mutex<Vec<RelayUrl>>>,
    known_peers: Arc<Mutex<HashSet<EndpointId>>>,
    excluded_cidrs: Arc<ArcSwap<Vec<IpCidr>>>,
}

impl IrohEndpoint {
    /// Binds a new [`iroh::Endpoint`] according to `config`.
    pub async fn bind(config: IrohEndpointConfig) -> anyhow::Result<Self> {
        ensure!(
            !config.disable_ip_transports || !config.relay_urls.is_empty(),
            "disable_ip_transports requires at least one relay_url"
        );
        ensure!(
            !config.require_relay_v3 || !config.relay_urls.is_empty(),
            "require_relay_v3 requires at least one relay_url"
        );

        let local_id = config.secret_key.public();

        let allowlist = PeerAllowlist::new(
            config
                .peers
                .iter()
                .map(|peer| peer.id)
                .filter(|id| *id != local_id),
        );

        let lookup = MemoryLookup::new();
        let mut initial_peers = HashSet::new();
        for peer in &config.peers {
            if peer.id == local_id {
                continue;
            }
            seed_peer_lookup(&lookup, peer.id, &config.relay_urls, &peer.direct_addrs);
            initial_peers.insert(peer.id);
        }

        let relay_mode = if config.relay_urls.is_empty() {
            RelayMode::Disabled
        } else {
            RelayMode::Custom(RelayMap::from_iter(config.relay_urls.clone()))
        };

        let mut alpns = Vec::with_capacity(1 + config.extra_alpns.len());
        alpns.push(PEER_ALPN.to_vec());
        alpns.extend(config.extra_alpns);

        // Cap datagram buffers so saturated relayed links drop stale packets
        // instead of queuing seconds of bufferbloat ahead of 2s EasyTier pings.
        const DATAGRAM_SEND_BUFFER_BYTES: usize = 128 * 1024;
        const DATAGRAM_RECV_BUFFER_BYTES: usize = 256 * 1024;

        let transport_config = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(VarInt::from_u32(MAX_CONCURRENT_BIDI_STREAMS))
            .max_concurrent_uni_streams(VarInt::from_u32(MAX_CONCURRENT_UNI_STREAMS))
            .datagram_send_buffer_size(DATAGRAM_SEND_BUFFER_BYTES)
            .datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_BYTES))
            .build();

        let excluded_cidrs = Arc::new(ArcSwap::from_pointee(config.excluded_cidrs));

        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(config.secret_key)
            .relay_mode(relay_mode)
            .alpns(alpns)
            .address_lookup(lookup.clone())
            .hooks(allowlist.clone())
            .transport_config(transport_config)
            .path_selector(Arc::new(MeshPathSelector::from_shared(
                excluded_cidrs.clone(),
            )));

        if config.require_relay_v3 {
            builder = builder.min_relay_protocol_version(RelayProtocolVersion::V3);
        }

        if config.disable_ip_transports {
            builder = builder.clear_ip_transports();
        } else if let Some(bind_addr) = config.bind_addr {
            builder = builder
                .clear_ip_transports()
                .bind_addr(bind_addr)
                .with_context(|| format!("invalid iroh bind address {bind_addr}"))?;
        }

        let endpoint = builder
            .bind()
            .await
            .context("failed to bind iroh endpoint")?;

        Ok(Self {
            endpoint,
            lookup,
            allowlist,
            relay_urls: Arc::new(Mutex::new(config.relay_urls)),
            known_peers: Arc::new(Mutex::new(initial_peers)),
            excluded_cidrs,
        })
    }

    /// Returns the underlying [`iroh::Endpoint`].
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns this endpoint's public [`EndpointId`].
    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns the live [`PeerAllowlist`] shared with the endpoint's hooks.
    pub fn allowlist(&self) -> &PeerAllowlist {
        &self.allowlist
    }

    /// Returns the in-memory address lookup backing this endpoint.
    pub fn lookup(&self) -> &MemoryLookup {
        &self.lookup
    }

    /// Atomically updates the excluded virtual subnets used by [`MeshPathSelector`].
    pub fn update_excluded_cidrs(&self, cidrs: Vec<IpCidr>) {
        self.excluded_cidrs.store(Arc::new(cidrs));
    }

    /// Updates a peer's addressing hints (combining `direct_addrs` with the
    /// endpoint's configured `relay_urls`).
    pub fn set_peer_addrs(&self, id: EndpointId, direct_addrs: &[SocketAddr]) {
        let relays = self
            .relay_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        seed_peer_lookup(&self.lookup, id, &relays, direct_addrs);
        self.known_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id);
    }

    /// Refreshes addressing hints in `MemoryLookup` and hot-updates the live
    /// `iroh::Endpoint` `RelayMap` when `relay_urls` change, pruning removed peers.
    pub fn sync_peers(&self, relay_urls: &[RelayUrl], peers: &[PeerHint]) {
        let prev_relays: HashSet<RelayUrl> = {
            let mut guard = self.relay_urls.lock().unwrap_or_else(|e| e.into_inner());
            let prev = guard.iter().cloned().collect();
            *guard = relay_urls.to_vec();
            prev
        };
        let next_relays: HashSet<RelayUrl> = relay_urls.iter().cloned().collect();
        if prev_relays != next_relays
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let ep = self.endpoint.clone();
            let to_add: Vec<RelayUrl> = next_relays.difference(&prev_relays).cloned().collect();
            let to_remove: Vec<RelayUrl> = prev_relays.difference(&next_relays).cloned().collect();
            handle.spawn(async move {
                for url in to_add {
                    let cfg = Arc::new(RelayConfig::from(url.clone()));
                    ep.insert_relay(url, cfg).await;
                }
                for url in to_remove {
                    ep.remove_relay(&url).await;
                }
            });
        }

        let local_id = self.id();
        let mut next_peers = HashSet::new();
        for peer in peers {
            if peer.id != local_id {
                seed_peer_lookup(&self.lookup, peer.id, relay_urls, &peer.direct_addrs);
                next_peers.insert(peer.id);
            }
        }
        let mut known = self.known_peers.lock().unwrap_or_else(|e| e.into_inner());
        for removed in known.difference(&next_peers) {
            self.lookup.remove_endpoint_info(*removed);
        }
        *known = next_peers;
    }

    /// Gracefully closes the underlying iroh endpoint.
    pub async fn close(self) {
        self.endpoint.close().await;
    }
}

fn seed_peer_lookup(
    lookup: &MemoryLookup,
    id: EndpointId,
    relay_urls: &[RelayUrl],
    direct_addrs: &[SocketAddr],
) {
    let mut addrs = Vec::with_capacity(relay_urls.len() + direct_addrs.len());
    for relay in relay_urls {
        addrs.push(TransportAddr::Relay(relay.clone()));
    }
    for sock in direct_addrs {
        addrs.push(TransportAddr::Ip(*sock));
    }
    lookup.set_endpoint_info(EndpointAddr::from_parts(id, addrs));
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn loopback_config(secret_key: SecretKey, peers: Vec<PeerHint>) -> IrohEndpointConfig {
        IrohEndpointConfig {
            secret_key,
            relay_urls: Vec::new(),
            peers,
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            disable_ip_transports: false,
            require_relay_v3: false,
            excluded_cidrs: Vec::new(),
            extra_alpns: Vec::new(),
        }
    }

    #[tokio::test]
    async fn memory_lookup_connects_two_minimal_endpoints_by_id_only() {
        let server_key = SecretKey::generate();
        let client_key = SecretKey::generate();

        let server = IrohEndpoint::bind(loopback_config(
            server_key,
            vec![PeerHint {
                id: client_key.public(),
                direct_addrs: Vec::new(),
            }],
        ))
        .await
        .unwrap();
        let server_sock = server.endpoint().addr().ip_addrs().next().copied().unwrap();

        let client = IrohEndpoint::bind(loopback_config(
            client_key,
            vec![PeerHint {
                id: server.id(),
                direct_addrs: vec![server_sock],
            }],
        ))
        .await
        .unwrap();

        let accept = tokio::spawn({
            let ep = server.endpoint().clone();
            async move { ep.accept().await.unwrap().await.unwrap() }
        });

        // Dial by EndpointId alone: MemoryLookup provides the loopback SocketAddr.
        let client_conn = tokio::time::timeout(
            Duration::from_secs(5),
            client.endpoint().connect(server.id(), PEER_ALPN),
        )
        .await
        .expect("connect timed out")
        .expect("connect by ID should succeed via MemoryLookup");

        let server_conn = tokio::time::timeout(Duration::from_secs(5), accept)
            .await
            .expect("accept timed out")
            .unwrap();
        assert_eq!(server_conn.remote_id(), client.id());
        assert_eq!(client_conn.remote_id(), server.id());

        // Bidi streams are capped at 0, so opening one must not succeed immediately.
        let bidi_result =
            tokio::time::timeout(Duration::from_millis(150), client_conn.open_bi()).await;
        assert!(
            bidi_result.is_err(),
            "bidi streams should be blocked when max_concurrent_bidi_streams = 0"
        );

        server.close().await;
        client.close().await;
    }

    #[tokio::test]
    async fn fixed_bind_port_fails_when_already_bound() {
        let first = IrohEndpoint::bind(loopback_config(SecretKey::generate(), Vec::new()))
            .await
            .unwrap();
        let occupied = first.endpoint().addr().ip_addrs().next().copied().unwrap();

        let mut second_cfg = loopback_config(SecretKey::generate(), Vec::new());
        second_cfg.bind_addr = Some(occupied);
        let err = IrohEndpoint::bind(second_cfg).await.unwrap_err();
        assert!(
            err.to_string().contains("failed to bind iroh endpoint"),
            "{err:#}"
        );

        first.close().await;
    }
}
