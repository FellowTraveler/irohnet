//! Mesh-mode configuration (`node.toml`) and locked-down EasyTier [`TomlConfig`]
//! generation (design spec §5).
//!
//! Supports both M2/M3 static peer lists and M4 admin-signed bundles
//! (`admin_pubkey` + `bundle_path`). In bundle mode, membership, static
//! virtual IPv4, relay URLs, and policy come authoritatively from the verified
//! signed bundle.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use cidr::{IpCidr, Ipv4Cidr, Ipv4Inet};
use easytier_core::config::toml::{ConfigLoader as _, NetworkIdentity, PeerConfig, TomlConfig};
use easytier_proto::common::CompressionAlgoPb;
use iroh::{EndpointId, PublicKey, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};

use crate::{
    BUNDLE_ALPN,
    bundle::SignedBundle,
    dns::{DEFAULT_DNS_TLD, validate_dns_tld},
    endpoint::{IrohEndpointConfig, PeerHint},
    endpoint_url,
};

/// Default virtual interface MTU: sized so full-MTU IPv4 packets plus EasyTier's
/// 16-byte `PeerManagerHeader` (`1120 + 16 = 1136 B`) stay below iroh's relayed
/// QUIC `max_datagram_size()` (~1162 B), avoiding TCP-over-TCP stream fallback on
/// relayed paths.
pub const DEFAULT_MESH_MTU: u32 = 1120;

/// Minimum allowed virtual interface MTU (IPv4 RFC 791 minimum).
const MIN_MESH_MTU: u32 = 576;

/// Maximum allowed virtual interface MTU (leaves headroom below `MAX_FRAME_BYTES`).
const MAX_MESH_MTU: u32 = 4000;

/// Default EasyTier logical network name when omitted from static `node.toml`.
pub const DEFAULT_NETWORK_NAME: &str = "irohnet";

/// One peer entry in static (non-bundle) `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodePeerConfig {
    pub name: String,
    pub endpoint_id: EndpointId,
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
}

/// Top-level `node.toml` configuration for an `irohnet` node.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Device hostname inside the mesh (derived from the signed bundle in M4 mode).
    #[serde(default)]
    pub hostname: String,
    /// Static virtual IPv4 address and prefix length (derived from the bundle in M4 mode).
    #[serde(default)]
    pub virtual_ipv4: Option<Ipv4Inet>,
    /// Path to the persistent `0600` device secret key file.
    pub key_path: PathBuf,
    /// Pinned Ed25519 admin public key for verifying signed bundles (M4).
    #[serde(default)]
    pub admin_pubkey: Option<PublicKey>,
    /// Path to the signed membership + policy bundle file on disk (M4).
    #[serde(default)]
    pub bundle_path: Option<PathBuf>,
    /// Optional path for the persisted monotonic bundle serial (defaults to `<bundle_path>.serial`).
    #[serde(default)]
    pub serial_state_path: Option<PathBuf>,
    /// Logical EasyTier network name (derived from the bundle in M4 mode).
    #[serde(default = "default_network_name")]
    pub network_name: String,
    /// Virtual interface MTU (defaults to 1120 so relayed packets stay in QUIC datagrams).
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    /// Disable TUN creation (for non-root or containerized tests).
    #[serde(default)]
    pub no_tun: bool,
    /// Optional explicit TUN device name (for example `utun9` or `irohnet0`).
    #[serde(default)]
    pub dev_name: Option<String>,
    /// Optional fixed UDP bind address for the iroh endpoint (default: ephemeral port 0).
    #[serde(default)]
    pub bind_addr: Option<SocketAddr>,
    /// Mesh relay URLs in static mode (overridden by bundle in M4 mode).
    #[serde(default)]
    pub relay_urls: Vec<RelayUrl>,
    /// Disable direct IP/UDP sockets and communicate exclusively via `relay_urls`.
    #[serde(default)]
    pub relay_only: bool,
    /// Require iroh relay protocol v3 (`iroh-relay` 1.6.0+ with `relay_urls`).
    #[serde(default)]
    pub require_relay_v3: bool,
    /// Additional IPv4/IPv6 CIDRs excluded from iroh direct underlay path selection.
    #[serde(default)]
    pub exclude_cidrs: Vec<IpCidr>,
    /// Optional loopback-only UDP address for the authoritative mesh DNS
    /// responder (for example `127.0.0.1:10053`, paired with `/etc/resolver/mesh`).
    #[serde(default)]
    pub dns_listen_addr: Option<SocketAddr>,
    /// Authoritative top-level domain served by mesh DNS (defaults to `"mesh"`).
    #[serde(default = "default_dns_tld")]
    pub dns_tld: String,
    /// Accept peer subnet routes granted in the signed bundle (defaults to `true`).
    #[serde(default = "default_accept_routes")]
    pub accept_routes: bool,
    /// Optional device name of an authorized exit node from the signed bundle.
    #[serde(default)]
    pub use_exit_node: Option<String>,
    /// Optional explicit CIDRs to route via `use_exit_node` (defaults to
    /// `["0.0.0.0/1", "128.0.0.0/1"]` when `use_exit_node` is set).
    #[serde(default)]
    pub exit_routes: Vec<Ipv4Cidr>,
    /// Optional Unix domain socket path for live `irohnet status` queries
    /// (for example `/var/run/irohnet.sock`).
    #[serde(default)]
    pub status_socket_path: Option<PathBuf>,
    /// Allowed mesh peers in static mode (ignored in M4 bundle mode).
    #[serde(default)]
    pub peers: Vec<NodePeerConfig>,
}

/// Effective runtime configuration resolved from a verified [`SignedBundle`].
#[derive(Debug, Clone)]
pub struct ResolvedBundleConfig {
    pub hostname: String,
    pub virtual_ipv4: Ipv4Inet,
    pub network_name: String,
    pub relay_urls: Vec<RelayUrl>,
    pub peers: Vec<NodePeerConfig>,
    pub advertise_routes: Vec<Ipv4Cidr>,
    pub peer_routes: Vec<Ipv4Cidr>,
    pub enable_exit_node: bool,
    pub exit_node_ip: Option<Ipv4Addr>,
    pub exit_routes: Vec<Ipv4Cidr>,
}

fn default_network_name() -> String {
    DEFAULT_NETWORK_NAME.to_owned()
}

fn default_mtu() -> u32 {
    DEFAULT_MESH_MTU
}

fn default_dns_tld() -> String {
    DEFAULT_DNS_TLD.to_owned()
}

fn default_accept_routes() -> bool {
    true
}

impl NodeConfig {
    /// Loads and validates a [`NodeConfig`] from a TOML file on disk.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read node config {}", path.display()))?;
        Self::from_toml_str(&raw)
            .with_context(|| format!("invalid node config in {}", path.display()))
    }

    /// Parses and validates a [`NodeConfig`] from a TOML string.
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        let cfg: Self = toml::from_str(raw).context("failed to parse node TOML")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Returns `true` when this node is configured for M4 signed-bundle mode.
    pub fn is_bundle_mode(&self) -> bool {
        self.admin_pubkey.is_some() && self.bundle_path.is_some()
    }

    /// Checks configuration invariants before starting the daemon.
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.admin_pubkey.is_some() == self.bundle_path.is_some(),
            "admin_pubkey and bundle_path must both be set (or both omitted)"
        );
        ensure!(
            (MIN_MESH_MTU..=MAX_MESH_MTU).contains(&self.mtu),
            "mtu {} out of supported range [{MIN_MESH_MTU}, {MAX_MESH_MTU}]",
            self.mtu
        );
        ensure!(
            !self.key_path.as_os_str().is_empty(),
            "key_path must not be empty"
        );
        ensure!(
            !self.relay_only || self.bind_addr.is_none(),
            "bind_addr cannot be combined with relay_only = true"
        );
        if let Some(dns_addr) = self.dns_listen_addr {
            ensure!(
                dns_addr.ip().is_loopback(),
                "dns_listen_addr {dns_addr} must be a loopback address (e.g. 127.0.0.1:10053)"
            );
        }
        validate_dns_tld(&self.dns_tld)?;

        if !self.is_bundle_mode() {
            ensure!(
                !self.hostname.trim().is_empty(),
                "hostname must not be empty"
            );
            let vip = self.virtual_ipv4.ok_or_else(|| {
                anyhow::anyhow!("virtual_ipv4 is required when not using a signed bundle")
            })?;
            ensure!(
                (1..=30).contains(&vip.network_length()),
                "virtual_ipv4 {} must have prefix length 1..=30",
                vip
            );
            ensure!(
                vip.address() != vip.first_address() && vip.address() != vip.last_address(),
                "virtual_ipv4 {} must be a host address (not network or broadcast)",
                vip
            );
            ensure!(
                self.use_exit_node.is_none()
                    && self.exit_routes.is_empty()
                    && self.serial_state_path.is_none(),
                "use_exit_node, exit_routes, and serial_state_path are only valid in signed-bundle mode"
            );
            ensure!(
                !self.network_name.trim().is_empty(),
                "network_name must not be empty"
            );
            ensure!(
                !self.relay_only || !self.relay_urls.is_empty(),
                "relay_only = true requires at least one entry in relay_urls"
            );
            ensure!(
                !self.require_relay_v3 || !self.relay_urls.is_empty(),
                "require_relay_v3 = true requires at least one entry in relay_urls"
            );
        }
        Ok(())
    }

    /// Resolves authoritative hostname, virtual IPv4, relay URLs, and peer list
    /// from a verified [`SignedBundle`], refusing to start if `local_id` is not
    /// enrolled in the bundle.
    pub fn resolve_with_bundle(
        &self,
        local_id: EndpointId,
        bundle: &SignedBundle,
    ) -> anyhow::Result<ResolvedBundleConfig> {
        let payload = bundle.payload();
        let Some(local_dev) = payload.device_by_id(&local_id) else {
            anyhow::bail!(
                "local endpoint ID {local_id} is not enrolled in signed bundle serial {}",
                bundle.serial()
            );
        };
        ensure!(
            !self.relay_only || !payload.relay_urls.is_empty(),
            "relay_only = true requires at least one relay_url in the signed bundle"
        );
        ensure!(
            !self.require_relay_v3 || !payload.relay_urls.is_empty(),
            "require_relay_v3 = true requires at least one relay_url in the signed bundle"
        );

        let virtual_ipv4 = Ipv4Inet::new(local_dev.ipv4, payload.subnet.network_length())
            .context("failed to build virtual_ipv4 from bundle")?;
        let peers = payload
            .devices
            .iter()
            .filter(|dev| dev.endpoint_id != local_id)
            .map(|dev| NodePeerConfig {
                name: dev.name.clone(),
                endpoint_id: dev.endpoint_id,
                direct_addrs: dev.direct_addrs.clone(),
            })
            .collect();

        let peer_routes = if self.accept_routes {
            payload
                .devices
                .iter()
                .filter(|dev| dev.endpoint_id != local_id)
                .flat_map(|dev| dev.advertise_routes.iter().copied())
                .collect()
        } else {
            Vec::new()
        };

        let (exit_node_ip, exit_routes) = if let Some(ref exit_name) = self.use_exit_node {
            let Some(exit_dev) = payload.device_by_name(exit_name) else {
                anyhow::bail!(
                    "use_exit_node {exit_name:?} not found in signed bundle serial {}",
                    bundle.serial()
                );
            };
            ensure!(
                exit_dev.endpoint_id != local_id,
                "use_exit_node {exit_name:?} cannot refer to the local device"
            );
            ensure!(
                exit_dev.exit_node,
                "device {exit_name:?} is not authorized as an exit_node in signed bundle serial {}",
                bundle.serial()
            );
            ensure!(
                !self.exit_routes.is_empty(),
                "use_exit_node requires explicit non-underlay exit_routes (default 0.0.0.0/1 + 128.0.0.0/1 full-tunnel capture is disabled until underlay socket binding is implemented)"
            );
            for &cidr in &self.exit_routes {
                ensure!(
                    cidr.network_length() > 1,
                    "exit_route {cidr} is too broad (prefix length must be >= 2 so iroh underlay sockets are not blackholed)"
                );
                ensure!(
                    !cidrs_overlap_v4(cidr, payload.subnet),
                    "exit_route {cidr} overlaps mesh subnet {}",
                    payload.subnet
                );
                ensure!(
                    !peer_routes.iter().any(|&pr| cidrs_overlap_v4(cidr, pr)),
                    "exit_route {cidr} overlaps an advertised peer subnet route"
                );
            }
            let routes = self.exit_routes.clone();
            (Some(exit_dev.ipv4), routes)
        } else {
            ensure!(
                self.exit_routes.is_empty(),
                "exit_routes cannot be set without use_exit_node"
            );
            (None, Vec::new())
        };

        Ok(ResolvedBundleConfig {
            hostname: local_dev.name.clone(),
            virtual_ipv4,
            network_name: payload.network_name.clone(),
            relay_urls: payload.relay_urls.clone(),
            peers,
            advertise_routes: local_dev.advertise_routes.clone(),
            peer_routes,
            enable_exit_node: local_dev.exit_node,
            exit_node_ip,
            exit_routes,
        })
    }

    /// Builds [`IrohEndpointConfig`] for static (M2/M3) mode.
    pub fn to_endpoint_config(&self, secret_key: SecretKey) -> IrohEndpointConfig {
        let virtual_ipv4 = self
            .virtual_ipv4
            .expect("validated static NodeConfig always has virtual_ipv4");
        self.build_endpoint_config(
            secret_key,
            virtual_ipv4.network(),
            &[],
            &self.relay_urls,
            &self.peers,
            Vec::new(),
        )
    }

    /// Builds [`IrohEndpointConfig`] for M4 signed-bundle mode (registers [`BUNDLE_ALPN`]).
    pub fn to_bundle_endpoint_config(
        &self,
        secret_key: SecretKey,
        resolved: &ResolvedBundleConfig,
    ) -> IrohEndpointConfig {
        let mut extra_excluded = resolved.peer_routes.clone();
        // Exclude custom scoped exit routes (> /1) so iroh does not loop underlay traffic
        // into the exit TUN route, while leaving default 0.0.0.0/1 + 128.0.0.0/1 un-excluded.
        for &cidr in &resolved.exit_routes {
            if cidr.network_length() > 1 && !extra_excluded.contains(&cidr) {
                extra_excluded.push(cidr);
            }
        }
        self.build_endpoint_config(
            secret_key,
            resolved.virtual_ipv4.network(),
            &extra_excluded,
            &resolved.relay_urls,
            &resolved.peers,
            vec![BUNDLE_ALPN.to_vec()],
        )
    }

    fn build_endpoint_config(
        &self,
        secret_key: SecretKey,
        virtual_subnet: Ipv4Cidr,
        peer_routes: &[Ipv4Cidr],
        relay_urls: &[RelayUrl],
        peers: &[NodePeerConfig],
        extra_alpns: Vec<Vec<u8>>,
    ) -> IrohEndpointConfig {
        let mut excluded: Vec<IpCidr> =
            Vec::with_capacity(1 + peer_routes.len() + self.exclude_cidrs.len());
        excluded.push(IpCidr::V4(virtual_subnet));
        for &cidr in peer_routes {
            let ip_cidr = IpCidr::V4(cidr);
            if !excluded.contains(&ip_cidr) {
                excluded.push(ip_cidr);
            }
        }
        for &cidr in &self.exclude_cidrs {
            if !excluded.contains(&cidr) {
                excluded.push(cidr);
            }
        }
        IrohEndpointConfig {
            secret_key,
            relay_urls: relay_urls.to_vec(),
            peers: peers
                .iter()
                .map(|peer| PeerHint {
                    id: peer.endpoint_id,
                    direct_addrs: peer.direct_addrs.clone(),
                })
                .collect(),
            bind_addr: self.bind_addr,
            disable_ip_transports: self.relay_only,
            require_relay_v3: self.require_relay_v3,
            excluded_cidrs: excluded,
            extra_alpns,
        }
    }

    /// Generates the locked-down EasyTier [`TomlConfig`] for static (M2/M3) mode.
    pub fn to_easytier_config(&self, local_id: EndpointId) -> TomlConfig {
        let virtual_ipv4 = self
            .virtual_ipv4
            .expect("validated static NodeConfig always has virtual_ipv4");
        self.build_easytier_config(
            local_id,
            &self.hostname,
            virtual_ipv4,
            &self.network_name,
            &self.peers,
        )
    }

    /// Generates the locked-down EasyTier [`TomlConfig`] for M4/M6 signed-bundle mode.
    pub fn to_bundle_easytier_config(
        &self,
        local_id: EndpointId,
        resolved: &ResolvedBundleConfig,
    ) -> TomlConfig {
        let config = self.build_easytier_config(
            local_id,
            &resolved.hostname,
            resolved.virtual_ipv4,
            &resolved.network_name,
            &resolved.peers,
        );
        for &cidr in &resolved.advertise_routes {
            config
                .add_proxy_cidr(cidr, None)
                .expect("validated bundle advertise_route is always valid");
        }
        // Restrict OS route installation strictly to signed peer subnet routes +
        // configured exit routes so rogue OSPF advertisements cannot add routes.
        let mut manual_routes = resolved.peer_routes.clone();
        for &cidr in &resolved.exit_routes {
            if !manual_routes.contains(&cidr) {
                manual_routes.push(cidr);
            }
        }
        config.set_routes(Some(manual_routes));

        if let Some(exit_ip) = resolved.exit_node_ip {
            config.set_exit_nodes(vec![IpAddr::V4(exit_ip)]);
        }

        let mut flags = config.get_flags();
        flags.enable_exit_node = resolved.enable_exit_node;
        flags.use_smoltcp = !resolved.advertise_routes.is_empty() || resolved.enable_exit_node;
        config.set_flags(flags);

        config
    }

    fn build_easytier_config(
        &self,
        local_id: EndpointId,
        hostname: &str,
        virtual_ipv4: Ipv4Inet,
        network_name: &str,
        peers_list: &[NodePeerConfig],
    ) -> TomlConfig {
        let config = TomlConfig::default();
        config.set_inst_name(hostname.to_owned());
        config.set_hostname(Some(hostname.to_owned()));
        config.set_ipv4(Some(virtual_ipv4));
        config.set_dhcp(false);
        config.set_dhcpv6(false);
        config.set_listeners(vec![endpoint_url(local_id)]);
        // Block rogue OSPF OS route injection in both static and bundle modes
        // (bundle mode overrides this with signed peer/exit routes).
        config.set_routes(Some(Vec::new()));
        config.set_stun_servers(Some(Vec::new()));
        config.set_stun_servers_v6(Some(Vec::new()));
        config.set_tcp_stun_servers(Some(Vec::new()));
        config.set_network_identity(NetworkIdentity::new(network_name.to_owned(), String::new()));

        let mut seen = BTreeSet::new();
        let peers = peers_list
            .iter()
            .filter(|peer| peer.endpoint_id != local_id && seen.insert(peer.endpoint_id))
            .map(|peer| PeerConfig {
                uri: endpoint_url(peer.endpoint_id),
                peer_public_key: None,
            })
            .collect();
        config.set_peers(peers);

        let mut flags = config.get_flags();
        flags.mtu = self.mtu;
        flags.no_tun = self.no_tun;
        flags.dev_name = self.dev_name.clone().unwrap_or_default();
        flags.enable_encryption = false;
        flags.private_mode = true;
        flags.data_compress_algo = CompressionAlgoPb::None as i32;
        flags.enable_ipv6 = false;
        flags.disable_p2p = true;
        flags.disable_udp_hole_punching = true;
        flags.disable_tcp_hole_punching = true;
        flags.disable_upnp = true;
        flags.p2p_only = true;
        flags.disable_relay_data = true;
        flags.enable_kcp_proxy = false;
        flags.disable_kcp_input = true;
        flags.disable_relay_kcp = true;
        flags.enable_quic_proxy = false;
        flags.disable_quic_input = true;
        flags.disable_relay_quic = true;
        config.set_flags(flags);

        config
    }
}

fn cidrs_overlap_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
