//! Live iroh connection registry for immediate peer revocation (design spec §3).
//!
//! Tracks every active [`iroh::endpoint::Connection`] by remote [`EndpointId`].
//! When a newer signed bundle removes a device, [`ConnectionRegistry::retain_allowed`]
//! immediately closes all live connections to that device with [`CODE_PEER_REVOKED`].

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

use iroh::{
    EndpointId, RelayUrl, TransportAddr,
    endpoint::{Connection, VarInt},
};

use crate::admission::PeerAllowlist;

/// Application close code sent when a live peer is revoked by a newer bundle.
pub const CODE_PEER_REVOKED: VarInt = VarInt::from_u32(0x1003);

/// Application close code sent when a peer tunnel is bounced because its active
/// relay URL was removed by a newer signed bundle.
pub const CODE_RELAY_CHANGED: VarInt = VarInt::from_u32(0x1004);

/// Application close code sent when an idle or cold peer tunnel is evicted by
/// the MGLRU on-demand tunnel pool.
pub const CODE_TUNNEL_IDLE: VarInt = VarInt::from_u32(0x1006);

const REASON_PEER_REVOKED: &[u8] = b"peer revoked";
const REASON_RELAY_CHANGED: &[u8] = b"relay removed by bundle";
const REASON_TUNNEL_IDLE: &[u8] = b"tunnel idle";

/// Maximum concurrent active connections retained per allowed peer.
const MAX_CONNS_PER_PEER: usize = 4;

/// Thread-safe tracker of live peer QUIC connections.
#[derive(Debug, Default)]
pub struct ConnectionRegistry {
    conns: Mutex<HashMap<EndpointId, Vec<Connection>>>,
    allowlist: Option<PeerAllowlist>,
}

impl ConnectionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry coupled with `allowlist` so [`Self::register`] atomically
    /// refuses connections to peers revoked between handshake and registration.
    pub fn with_allowlist(allowlist: PeerAllowlist) -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            allowlist: Some(allowlist),
        }
    }

    /// Registers an established peer connection, pruning any already-closed
    /// connections for the same peer.
    ///
    /// Returns `false` (and immediately closes `conn` with [`CODE_PEER_REVOKED`])
    /// if the coupled [`PeerAllowlist`] no longer admits the remote peer.
    pub fn register(&self, conn: Connection) -> bool {
        let remote = conn.remote_id();
        let mut evicted = Vec::new();
        {
            let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref allowlist) = self.allowlist
                && !allowlist.is_peer_allowed(&remote)
            {
                drop(map);
                conn.close(CODE_PEER_REVOKED, REASON_PEER_REVOKED);
                return false;
            }
            let list = map.entry(remote).or_default();
            list.retain(|existing| existing.close_reason().is_none());
            while list.len() >= MAX_CONNS_PER_PEER {
                evicted.push(list.remove(0));
            }
            list.push(conn);
        }
        for old in evicted {
            if old.close_reason().is_none() {
                old.close(VarInt::from_u32(0), b"superseded by newer connection");
            }
        }
        true
    }

    /// Immediately closes all tracked connections belonging to `peer`.
    pub fn revoke_peer(&self, peer: &EndpointId) -> usize {
        let removed = self
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer)
            .unwrap_or_default();
        close_connections(removed, CODE_PEER_REVOKED, REASON_PEER_REVOKED)
    }

    /// Closes tracked connections belonging to `peer` with [`CODE_TUNNEL_IDLE`]
    /// when evicted by the MGLRU on-demand tunnel pool.
    pub fn close_idle_peer(&self, peer: &EndpointId) -> usize {
        let removed = self
            .conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer)
            .unwrap_or_default();
        close_connections(removed, CODE_TUNNEL_IDLE, REASON_TUNNEL_IDLE)
    }

    /// Closes and removes all tracked connections whose remote [`EndpointId`]
    /// is not in `allowed`. Returns the number of live connections closed.
    pub fn retain_allowed(&self, allowed: &HashSet<EndpointId>) -> usize {
        let mut to_close = Vec::new();
        {
            let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|id, conns| {
                if allowed.contains(id) {
                    conns.retain(|c| c.close_reason().is_none());
                    !conns.is_empty()
                } else {
                    to_close.append(conns);
                    false
                }
            });
        }
        close_connections(to_close, CODE_PEER_REVOKED, REASON_PEER_REVOKED)
    }

    /// Closes every tracked connection (used when the local device is revoked).
    pub fn close_all(&self, reason: &[u8]) -> usize {
        let drained: Vec<Connection> = {
            let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            map.drain().flat_map(|(_, conns)| conns).collect()
        };
        close_connections(drained, CODE_PEER_REVOKED, reason)
    }

    /// Closes tracked peer connections whose currently selected path uses a
    /// relay URL in `removed_relays`, prompting immediate reconnect on the new
    /// relay set while leaving direct IP tunnels and migrated tunnels untouched.
    pub fn close_for_removed_relays(&self, removed_relays: &HashSet<RelayUrl>) -> usize {
        if removed_relays.is_empty() {
            return 0;
        }
        let mut to_close = Vec::new();
        {
            let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, conns| {
                let mut kept = Vec::with_capacity(conns.len());
                for conn in conns.drain(..) {
                    if conn.close_reason().is_some() {
                        continue;
                    }
                    if selected_relay_url(&conn).is_some_and(|u| removed_relays.contains(&u)) {
                        to_close.push(conn);
                    } else {
                        kept.push(conn);
                    }
                }
                *conns = kept;
                !conns.is_empty()
            });
        }
        close_connections(to_close, CODE_RELAY_CHANGED, REASON_RELAY_CHANGED)
    }

    /// Returns the number of currently open tracked connections.
    pub fn active_count(&self) -> usize {
        let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, conns| {
            conns.retain(|c| c.close_reason().is_none());
            !conns.is_empty()
        });
        map.values().map(Vec::len).sum()
    }

    /// Returns a snapshot of currently open tracked connections, preferring the
    /// best active handle per peer (`direct` > `relayed` > `connecting`).
    pub fn live_connections(&self) -> Vec<(EndpointId, Connection)> {
        let mut map = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, conns| {
            conns.retain(|c| c.close_reason().is_none());
            !conns.is_empty()
        });
        map.iter()
            .filter_map(|(&id, conns)| {
                conns
                    .iter()
                    .max_by_key(|c| conn_path_rank(c))
                    .cloned()
                    .map(|c| (id, c))
            })
            .collect()
    }
}

fn conn_path_rank(conn: &Connection) -> u8 {
    let paths = conn.paths();
    let Some(selected) = paths.iter().find(|p| p.is_selected()) else {
        return 0;
    };
    if selected.is_ip() {
        2
    } else if selected.is_relay() {
        1
    } else {
        0
    }
}

fn selected_relay_url(conn: &Connection) -> Option<RelayUrl> {
    let paths = conn.paths();
    let selected = paths.iter().find(|p| p.is_selected())?;
    match selected.remote_addr() {
        TransportAddr::Relay(url) => Some(url.clone()),
        _ => None,
    }
}

fn close_connections(conns: Vec<Connection>, code: VarInt, reason: &[u8]) -> usize {
    let mut closed = 0;
    for conn in conns {
        if conn.close_reason().is_none() {
            conn.close(code, reason);
            closed += 1;
        }
    }
    closed
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::SecretKey;

    use super::*;
    use crate::{
        PEER_ALPN,
        endpoint::{IrohEndpoint, IrohEndpointConfig, PeerHint},
        mdns::MdnsMode,
    };

    #[tokio::test]
    async fn retain_allowed_immediately_closes_revoked_peer_connection() {
        let k_a = SecretKey::generate();
        let k_b = SecretKey::generate();
        let server = IrohEndpoint::bind(IrohEndpointConfig {
            secret_key: k_a,
            relay_urls: Vec::new(),
            peers: vec![PeerHint {
                id: k_b.public(),
                direct_addrs: Vec::new(),
            }],
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            disable_ip_transports: false,
            require_relay_v3: false,
            relay_auth_token: None,
            excluded_cidrs: Vec::new(),
            mdns: MdnsMode::Off,
            extra_alpns: Vec::new(),
        })
        .await
        .unwrap();
        let server_sock = server.endpoint().addr().ip_addrs().next().copied().unwrap();

        let client = IrohEndpoint::bind(IrohEndpointConfig {
            secret_key: k_b,
            relay_urls: Vec::new(),
            peers: vec![PeerHint {
                id: server.id(),
                direct_addrs: vec![server_sock],
            }],
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            disable_ip_transports: false,
            require_relay_v3: false,
            relay_auth_token: None,
            excluded_cidrs: Vec::new(),
            mdns: MdnsMode::Off,
            extra_alpns: Vec::new(),
        })
        .await
        .unwrap();

        let accept = tokio::spawn({
            let ep = server.endpoint().clone();
            async move { ep.accept().await.unwrap().await.unwrap() }
        });

        let client_conn = client
            .endpoint()
            .connect(server.id(), PEER_ALPN)
            .await
            .unwrap();
        let server_conn = accept.await.unwrap();

        let registry = ConnectionRegistry::new();
        registry.register(server_conn);
        assert_eq!(registry.active_count(), 1);

        // Direct loopback connection must NOT be closed by close_for_removed_relays.
        let removed: HashSet<RelayUrl> =
            ["https://old-relay.example.invalid/".parse().unwrap()].into();
        assert_eq!(registry.close_for_removed_relays(&removed), 0);
        assert_eq!(registry.active_count(), 1);

        // Revoking client by removing it from allowed set must close the QUIC conn.
        let closed = registry.retain_allowed(&HashSet::new());
        assert_eq!(closed, 1);
        assert_eq!(registry.active_count(), 0);

        let err = tokio::time::timeout(Duration::from_secs(5), client_conn.closed())
            .await
            .expect("revoked connection never closed on client");
        assert!(
            matches!(
                err,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
                    if f.error_code == CODE_PEER_REVOKED
            ),
            "unexpected close error: {err:?}"
        );

        server.close().await;
        client.close().await;
    }
}
