//! Validation and redacted `Debug` implementation for [`NodeConfig`].

use std::{collections::HashSet, fmt, net::IpAddr};

use anyhow::ensure;

use super::{MAX_MESH_MTU, MIN_MESH_MTU, NodeConfig};
use crate::{
    dns::validate_dns_tld, endpoint::validate_relay_auth_token, mdns::MdnsMode,
    mglru::MIN_IDLE_TUNNEL_TIMEOUT_SECS,
};

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("hostname", &self.hostname)
            .field("virtual_ipv4", &self.virtual_ipv4)
            .field("key_path", &self.key_path)
            .field("extra_key_paths", &self.extra_key_paths)
            .field("admin_pubkey", &self.admin_pubkey)
            .field("bundle_path", &self.bundle_path)
            .field("network_name", &self.network_name)
            .field("mtu", &self.mtu)
            .field("no_tun", &self.no_tun)
            .field("relay_only", &self.relay_only)
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("dns_listen_addr", &self.dns_listen_addr)
            .field("dns_tld", &self.dns_tld)
            .field("peers_count", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl NodeConfig {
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
        self.validate_extra_keys()?;
        if let Some(ref dev) = self.dev_name {
            validate_dev_name(dev)?;
        }
        self.validate_transport_and_dns()?;
        ensure!(
            self.idle_tunnel_timeout_secs >= MIN_IDLE_TUNNEL_TIMEOUT_SECS,
            "idle_tunnel_timeout_secs ({}) must be at least {MIN_IDLE_TUNNEL_TIMEOUT_SECS}",
            self.idle_tunnel_timeout_secs
        );
        if !self.is_bundle_mode() {
            self.validate_static_mode()?;
        }
        Ok(())
    }

    fn validate_extra_keys(&self) -> anyhow::Result<()> {
        if self.extra_key_paths.is_empty() {
            return Ok(());
        }
        ensure!(
            self.is_bundle_mode(),
            "extra_key_paths requires signed-bundle mode (set admin_pubkey and bundle_path)"
        );
        ensure!(
            self.bind_addr.is_none(),
            "bind_addr cannot be combined with extra_key_paths"
        );
        let mut seen = HashSet::new();
        seen.insert(self.key_path.as_path());
        for extra in &self.extra_key_paths {
            ensure!(
                !extra.as_os_str().is_empty(),
                "extra_key_paths entries must not be empty"
            );
            ensure!(
                seen.insert(extra.as_path()),
                "duplicate key path {} in extra_key_paths",
                extra.display()
            );
        }
        if cfg!(target_os = "macos") && !self.no_tun {
            ensure!(
                self.dev_name
                    .as_deref()
                    .is_some_and(|n| !n.trim().is_empty()),
                "extra_key_paths on macOS requires an explicit dev_name (for example dev_name = \"utun9\")"
            );
        }
        Ok(())
    }

    fn validate_transport_and_dns(&self) -> anyhow::Result<()> {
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
        if let Some(ref tld) = self.dns_tld {
            validate_dns_tld(tld)?;
        }
        Ok(())
    }

    fn validate_static_mode(&self) -> anyhow::Result<()> {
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
        Ok(())
    }
}

/// Validates a TUN interface name (`dev_name` in `node.toml` or `irohnet join --dev-name`).
pub fn validate_dev_name(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "dev_name must not be empty");
    ensure!(
        trimmed.len() <= 64,
        "dev_name {trimmed:?} must be at most 64 bytes"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        trimmed.len() <= 15,
        "Linux dev_name {trimmed:?} must be at most 15 bytes (IFNAMSIZ - 1)"
    );
    ensure!(
        !trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\')),
        "dev_name {trimmed:?} contains invalid characters"
    );
    #[cfg(unix)]
    ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "dev_name {trimmed:?} must not contain whitespace"
    );
    Ok(trimmed.to_owned())
}
