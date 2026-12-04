//! Mesh-mode configuration (`node.toml`) and locked-down EasyTier [`TomlConfig`]
//! generation (design spec §5).
//!
//! All EasyTier transport/security flags are derived here rather than left to
//! manual CLI flags, keeping mesh mode fail-closed.

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use cidr::{Ipv4Cidr, Ipv4Inet};
use easytier_core::config::toml::{ConfigLoader as _, NetworkIdentity, PeerConfig, TomlConfig};
use easytier_proto::common::CompressionAlgoPb;
use iroh::{EndpointId, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};

use crate::{
    endpoint::{IrohEndpointConfig, PeerHint},
    endpoint_url,
};

/// Default virtual interface MTU (design decision D12).
pub const DEFAULT_MESH_MTU: u32 = 1280;

/// Minimum allowed virtual interface MTU (IPv4 RFC 791 minimum).
const MIN_MESH_MTU: u32 = 576;

/// Maximum allowed virtual interface MTU (leaves headroom below `MAX_FRAME_BYTES`).
const MAX_MESH_MTU: u32 = 4000;

/// Default EasyTier logical network name when omitted from `node.toml`.
pub const DEFAULT_NETWORK_NAME: &str = "irohnet";

/// One peer entry in `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NodePeerConfig {
    /// Human-readable device name (for logs and operator clarity).
    pub name: String,
    /// Peer's Ed25519 iroh [`EndpointId`] (64-char hex or z32).
    pub endpoint_id: EndpointId,
    /// Optional direct UDP socket addresses (useful on LANs or fixed IPs).
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
}

/// Top-level `node.toml` configuration for an irohnet node in M2.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct NodeConfig {
    /// Device hostname inside the mesh.
    pub hostname: String,
    /// Static virtual IPv4 address and prefix length (for example `10.77.0.1/16`).
    pub virtual_ipv4: Ipv4Inet,
    /// Path to the persistent `0600` device secret key file.
    pub key_path: PathBuf,
    /// Logical EasyTier network name (all nodes in the same mesh must match).
    #[serde(default = "default_network_name")]
    pub network_name: String,
    /// Virtual interface MTU (defaults to 1280, design decision D12).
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
    /// Mesh relay URLs. Empty selects `RelayMode::Disabled`; non-empty selects
    /// `RelayMode::Custom`. Default n0 relays are never enabled.
    #[serde(default)]
    pub relay_urls: Vec<RelayUrl>,
    /// Disable direct IP/UDP sockets and communicate exclusively via configured
    /// `relay_urls` (useful for testing and strict relay-only deployments).
    #[serde(default)]
    pub relay_only: bool,
    /// Require iroh relay protocol v3 (`iroh-relay` 1.6.0+ with `relay_urls`),
    /// preventing a malicious relay from replaying handshake signatures.
    #[serde(default)]
    pub require_relay_v3: bool,
    /// Additional IPv4 CIDRs excluded from iroh direct underlay path selection
    /// (the mesh's own `virtual_ipv4` subnet is always excluded automatically;
    /// add e.g. `100.64.0.0/10` to avoid piggybacking on Tailscale's `utun`).
    #[serde(default)]
    pub exclude_cidrs: Vec<Ipv4Cidr>,
    /// Allowed mesh peers.
    #[serde(default)]
    pub peers: Vec<NodePeerConfig>,
}

fn default_network_name() -> String {
    DEFAULT_NETWORK_NAME.to_owned()
}

fn default_mtu() -> u32 {
    DEFAULT_MESH_MTU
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

    /// Checks configuration invariants before starting the daemon.
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.hostname.trim().is_empty(),
            "hostname must not be empty"
        );
        ensure!(
            !self.network_name.trim().is_empty(),
            "network_name must not be empty"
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
            !self.relay_only || !self.relay_urls.is_empty(),
            "relay_only = true requires at least one entry in relay_urls"
        );
        ensure!(
            !self.relay_only || self.bind_addr.is_none(),
            "bind_addr cannot be combined with relay_only = true"
        );
        ensure!(
            !self.require_relay_v3 || !self.relay_urls.is_empty(),
            "require_relay_v3 = true requires at least one entry in relay_urls"
        );
        Ok(())
    }

    /// Builds the [`IrohEndpointConfig`] for this node.
    pub fn to_endpoint_config(&self, secret_key: SecretKey) -> IrohEndpointConfig {
        let mut excluded = Vec::with_capacity(1 + self.exclude_cidrs.len());
        excluded.push(self.virtual_ipv4.network());
        for cidr in &self.exclude_cidrs {
            if !excluded.contains(cidr) {
                excluded.push(*cidr);
            }
        }
        IrohEndpointConfig {
            secret_key,
            relay_urls: self.relay_urls.clone(),
            peers: self
                .peers
                .iter()
                .map(|peer| PeerHint {
                    id: peer.endpoint_id,
                    direct_addrs: peer.direct_addrs.clone(),
                })
                .collect(),
            bind_addr: self.bind_addr,
            disable_ip_transports: self.relay_only,
            require_relay_v3: self.require_relay_v3,
            excluded_ipv4_cidrs: excluded,
            extra_alpns: Vec::new(),
        }
    }

    /// Generates the locked-down EasyTier [`TomlConfig`] for mesh mode
    /// (design spec §5).
    pub fn to_easytier_config(&self, local_id: EndpointId) -> TomlConfig {
        let config = TomlConfig::default();
        config.set_inst_name(self.hostname.clone());
        config.set_hostname(Some(self.hostname.clone()));
        config.set_ipv4(Some(self.virtual_ipv4));
        config.set_dhcp(false);
        config.set_dhcpv6(false);
        config.set_listeners(vec![endpoint_url(local_id)]);
        config.set_stun_servers(Some(Vec::new()));
        config.set_stun_servers_v6(Some(Vec::new()));
        config.set_tcp_stun_servers(Some(Vec::new()));
        config.set_network_identity(NetworkIdentity::new(
            self.network_name.clone(),
            String::new(),
        ));

        let mut seen = BTreeSet::new();
        let peers = self
            .peers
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_node_toml_and_generates_locked_down_easytier_config() {
        let local_id = SecretKey::generate().public();
        let peer_id = SecretKey::generate().public();
        let toml_str = format!(
            r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/irohnet-test/device.key"
relay_urls = ["https://relay.example.invalid"]
exclude_cidrs = ["100.64.0.0/10"]

[[peers]]
name = "self-entry"
endpoint_id = "{local_id}"

[[peers]]
name = "laptop"
endpoint_id = "{peer_id}"
direct_addrs = ["127.0.0.1:41641"]

[[peers]]
name = "laptop-dup"
endpoint_id = "{peer_id}"
"#
        );

        let node = NodeConfig::from_toml_str(&toml_str).unwrap();
        assert_eq!(node.mtu, DEFAULT_MESH_MTU);
        assert_eq!(node.network_name, DEFAULT_NETWORK_NAME);
        assert_eq!(node.relay_urls.len(), 1);
        let ep_cfg = node.to_endpoint_config(SecretKey::generate());
        assert_eq!(
            ep_cfg.excluded_ipv4_cidrs,
            vec![
                "10.77.0.0/16".parse::<Ipv4Cidr>().unwrap(),
                "100.64.0.0/10".parse::<Ipv4Cidr>().unwrap(),
            ]
        );

        let et = node.to_easytier_config(local_id);
        assert_eq!(et.get_listeners(), Some(vec![endpoint_url(local_id)]));
        assert_eq!(
            et.get_peers(),
            vec![PeerConfig {
                uri: endpoint_url(peer_id),
                peer_public_key: None,
            }]
        );
        assert_eq!(et.get_ipv4(), Some("10.77.0.1/16".parse().unwrap()));
        assert!(!et.get_dhcp());
        assert_eq!(et.get_stun_servers(), Some(Vec::new()));
        assert_eq!(et.get_stun_servers_v6(), Some(Vec::new()));
        assert_eq!(et.get_tcp_stun_servers(), Some(Vec::new()));

        let flags = et.get_flags();
        assert_eq!(flags.mtu, 1280);
        assert!(!flags.enable_encryption);
        assert_eq!(flags.data_compress_algo, CompressionAlgoPb::None as i32);
        assert!(!flags.enable_ipv6);
        assert!(flags.disable_p2p);
        assert!(flags.disable_udp_hole_punching);
        assert!(flags.disable_tcp_hole_punching);
        assert!(flags.disable_upnp);
        assert!(flags.p2p_only);
        assert!(flags.disable_relay_data);
        assert!(!flags.enable_kcp_proxy);
        assert!(flags.disable_kcp_input);
        assert!(!flags.enable_quic_proxy);
        assert!(flags.disable_quic_input);
    }

    #[test]
    fn rejects_invalid_mtu_and_empty_hostname() {
        let bad_mtu = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
mtu = 5000
"#;
        assert!(NodeConfig::from_toml_str(bad_mtu).is_err());

        let empty_host = r#"
hostname = "   "
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
"#;
        assert!(NodeConfig::from_toml_str(empty_host).is_err());
    }

    #[test]
    fn validates_relay_only_and_require_relay_v3_options() {
        // relay_only without relay_urls must fail.
        let no_relays = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
"#;
        assert!(NodeConfig::from_toml_str(no_relays).is_err());

        // relay_only with bind_addr must fail.
        let with_bind = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
bind_addr = "0.0.0.0:41641"
relay_urls = ["https://relay.example.invalid"]
"#;
        assert!(NodeConfig::from_toml_str(with_bind).is_err());

        // require_relay_v3 without relay_urls must fail.
        let v3_no_relays = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
require_relay_v3 = true
"#;
        assert!(NodeConfig::from_toml_str(v3_no_relays).is_err());

        // Valid relay_only + require_relay_v3 propagates to IrohEndpointConfig.
        let ok = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
require_relay_v3 = true
relay_urls = ["https://relay.example.invalid"]
"#;
        let cfg = NodeConfig::from_toml_str(ok).unwrap();
        let ep_cfg = cfg.to_endpoint_config(SecretKey::generate());
        assert!(ep_cfg.disable_ip_transports);
        assert!(ep_cfg.require_relay_v3);
    }
}
