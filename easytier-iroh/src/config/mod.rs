//! Mesh-mode configuration (`node.toml`) and locked-down EasyTier [`TomlConfig`]
//! generation (design spec §5).
//!
//! Supports both M2/M3 static peer lists and M4 admin-signed bundles
//! (`admin_pubkey` + `bundle_path`). In bundle mode, membership, static
//! virtual IPv4, relay URLs, and policy come authoritatively from the verified
//! signed bundle.

mod builder;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use cidr::{IpCidr, Ipv4Cidr, Ipv4Inet};
use iroh::{EndpointId, PublicKey, RelayUrl};
use serde::{Deserialize, Serialize};

use crate::{
    bundle::SignedBundle,
    dns::{DEFAULT_DNS_TLD, validate_dns_tld},
    endpoint::validate_relay_auth_token,
    mdns::MdnsMode,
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
    /// Optional bearer token (`Authorization: Bearer <token>`) for private
    /// `iroh-relay` servers configured with `access.shared_token`.
    #[serde(default)]
    pub relay_auth_token: Option<String>,
    /// Local-network mDNS discovery mode (`"listen"` default, `"advertise"` for
    /// LAN servers, or `"off"`). Forced to `"off"` when `relay_only = true`.
    #[serde(default)]
    pub mdns: MdnsMode,
    /// Additional IPv4/IPv6 CIDRs excluded from iroh direct underlay path selection.
    #[serde(default)]
    pub exclude_cidrs: Vec<IpCidr>,
    /// Optional loopback or local mesh TUN UDP address for the authoritative mesh
    /// DNS responder (for example `127.0.0.1:10053` or `<virtual_ipv4>:10053`).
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
    /// Explicit non-underlay CIDRs to route via `use_exit_node` (prefix length >= 2).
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
        ensure!(
            !self.relay_only || self.mdns != MdnsMode::Advertise,
            "mdns = \"advertise\" cannot be combined with relay_only = true"
        );
        if let Some(dns_addr) = self.dns_listen_addr {
            ensure!(
                !dns_addr.ip().is_unspecified() && !dns_addr.ip().is_multicast(),
                "dns_listen_addr {dns_addr} must be loopback or this node's virtual_ipv4"
            );
            if !self.is_bundle_mode() {
                let allowed = dns_addr.ip().is_loopback()
                    || self
                        .virtual_ipv4
                        .is_some_and(|vip| dns_addr.ip() == IpAddr::V4(vip.address()));
                ensure!(
                    allowed,
                    "dns_listen_addr {dns_addr} must be loopback or this node's virtual_ipv4"
                );
            }
        }
        if let Some(ref tok) = self.relay_auth_token {
            validate_relay_auth_token(tok)?;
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
        if let Some(dns_addr) = self.dns_listen_addr {
            ensure!(
                dns_addr.ip().is_loopback() || dns_addr.ip() == IpAddr::V4(local_dev.ipv4),
                "dns_listen_addr {dns_addr} must be loopback or this node's bundle virtual_ipv4 ({})",
                local_dev.ipv4
            );
        }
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
            (Some(exit_dev.ipv4), self.exit_routes.clone())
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
}

fn cidrs_overlap_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

#[cfg(test)]
#[path = "../config_tests.rs"]
mod tests;
