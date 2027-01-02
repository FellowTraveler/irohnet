//! Device naming, IPv4 allocation, and `node.toml` generation for enrollment.

use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, bail, ensure};
use iroh::PublicKey;
use serde::Serialize;

use crate::{
    bundle::{BundlePayload, validate_device_name},
    mdns::MdnsMode,
};

const STRIP_HOST_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home.arpa",
    ".home",
    ".localdomain",
    ".internal",
];

/// Picks the first unused host IPv4 address inside `payload.subnet`.
pub fn next_available_ipv4(payload: &BundlePayload) -> anyhow::Result<Ipv4Addr> {
    let used: BTreeSet<u32> = payload.devices.iter().map(|d| u32::from(d.ipv4)).collect();
    let first = u32::from(payload.subnet.first_address()).saturating_add(1);
    let last = u32::from(payload.subnet.last_address()).saturating_sub(1);
    for ip_u32 in first..=last {
        if !used.contains(&ip_u32) {
            return Ok(Ipv4Addr::from(ip_u32));
        }
    }
    bail!(
        "no free host IPv4 addresses remaining in subnet {}",
        payload.subnet
    );
}

/// Sanitizes an OS hostname or messy input into a valid dot-separated mesh DNS name.
///
/// Strips common local domain suffixes (`.local`, `.lan`, `.home`, `.home.arpa`,
/// `.localdomain`, `.internal`) and sanitizes each dot-separated label independently
/// so hierarchical names like `macos_build.austin` become `macos-build.austin`.
pub fn sanitize_device_name(raw: &str) -> anyhow::Result<String> {
    let mut base = raw.trim().to_ascii_lowercase();
    for suffix in STRIP_HOST_SUFFIXES {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped.to_owned();
            break;
        }
    }
    let mut labels = Vec::new();
    for part in base.split('.') {
        let label = sanitize_dns_label(part);
        if !label.is_empty() {
            labels.push(label);
        }
    }
    let mut out = labels.join(".");
    if out.len() > 190 {
        out.truncate(190);
        while out.ends_with(['.', '-']) {
            out.pop();
        }
    }
    ensure!(
        !out.is_empty(),
        "could not derive a valid mesh device name from {raw:?}; pass --name explicitly"
    );
    validate_device_name(&out)?;
    Ok(out)
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut last_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() == 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Validates an operator-supplied `--name` value without silently rewriting it.
///
/// Rejects invalid characters (such as underscores) with a hint showing the
/// closest valid DNS name when one can be derived.
pub fn validate_explicit_device_name(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Err(err) = validate_device_name(&trimmed) {
        if let Ok(suggestion) = sanitize_device_name(raw)
            && suggestion != trimmed
        {
            bail!("invalid --name {raw:?}: {err} (try --name {suggestion:?})");
        }
        bail!("invalid --name {raw:?}: {err}");
    }
    Ok(trimmed)
}

#[derive(Serialize)]
struct GeneratedNodeToml {
    key_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev_name: Option<String>,
    admin_pubkey: String,
    bundle_path: String,
    status_socket_path: String,
    require_relay_v3: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_auth_token: Option<String>,
    mdns: MdnsMode,
    exclude_cidrs: Vec<&'static str>,
    dns_listen_addr: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_tld: Option<String>,
    accept_routes: bool,
}

/// Parameters for generating a `node.toml` during `irohnet join`.
pub struct NodeTomlOptions<'a> {
    pub admin_pubkey: PublicKey,
    pub key_path: &'a Path,
    pub dev_name: Option<&'a str>,
    pub bundle_path: &'a Path,
    pub status_socket_path: &'a Path,
    pub dns_tld: Option<&'a str>,
    pub require_relay_v3: bool,
    pub relay_auth_token: Option<&'a str>,
}

/// Generates a clean, properly TOML-escaped `node.toml` configuration for a newly enrolled device.
///
/// When `dns_tld` is `None`, the node omits `dns_tld` from `node.toml` so it
/// automatically defaults to `network_name` from `bundle.signed`.
pub fn generate_node_toml(opts: &NodeTomlOptions<'_>) -> anyhow::Result<String> {
    let doc = GeneratedNodeToml {
        key_path: opts.key_path.display().to_string(),
        dev_name: opts.dev_name.map(str::to_owned),
        admin_pubkey: opts.admin_pubkey.to_string(),
        bundle_path: opts.bundle_path.display().to_string(),
        status_socket_path: opts.status_socket_path.display().to_string(),
        require_relay_v3: opts.require_relay_v3,
        relay_auth_token: opts.relay_auth_token.map(str::to_owned),
        mdns: MdnsMode::Listen,
        exclude_cidrs: vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
        dns_listen_addr: "127.0.0.1:10053",
        dns_tld: opts.dns_tld.map(str::to_owned),
        accept_routes: true,
    };
    let body = toml::to_string_pretty(&doc).context("failed to serialize generated node.toml")?;
    Ok(format!("# Generated by `irohnet join`\n{body}"))
}

/// Default single-mesh TUN interface name on Linux and Windows.
pub const DEFAULT_TUN_DEV_NAME: &str = "irohnet";

/// Computes the default TUN interface name written into `node.toml` by
/// `irohnet join` when `--dev-name` is not explicitly specified.
///
/// - On Linux and Windows: `"irohnet"` for single-mesh joins, or
///   `"iroh-<multi>"` (clamped to 15 bytes on Linux for `IFNAMSIZ - 1`) for
///   `--multi <name>` installs so concurrent meshes never collide.
/// - On macOS (and other OSes that enforce kernel-assigned `utunN` names):
///   `None`.
pub fn default_join_dev_name(multi: Option<&str>) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        Some(default_named_tun_for_multi(multi))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = multi;
        None
    }
}

#[cfg(any(test, target_os = "linux", target_os = "windows"))]
fn default_named_tun_for_multi(multi: Option<&str>) -> String {
    let Some(name) = multi.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_TUN_DEV_NAME.to_owned();
    };
    let mut candidate = format!("iroh-{name}");
    if candidate.len() > 15 {
        candidate.truncate(15);
        while candidate.ends_with(['-', '_']) {
            candidate.pop();
        }
    }
    candidate
}

/// Returns the current Unix epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::config::{NodeConfig, validate_dev_name};

    #[test]
    fn generate_node_toml_includes_or_omits_dev_name_and_round_trips() {
        let admin = SecretKey::generate().public();
        let with_dev = generate_node_toml(&NodeTomlOptions {
            admin_pubkey: admin,
            key_path: Path::new("/etc/irohnet/device.key"),
            dev_name: Some("iroh0"),
            bundle_path: Path::new("/var/lib/irohnet/bundle.signed"),
            status_socket_path: Path::new("/run/irohnet/status.sock"),
            dns_tld: None,
            require_relay_v3: true,
            relay_auth_token: None,
        })
        .unwrap();
        assert!(with_dev.contains("dev_name = \"iroh0\""));
        let parsed = NodeConfig::from_toml_str(&with_dev).unwrap();
        assert_eq!(parsed.dev_name.as_deref(), Some("iroh0"));

        let without_dev = generate_node_toml(&NodeTomlOptions {
            admin_pubkey: admin,
            key_path: Path::new("/etc/irohnet/device.key"),
            dev_name: None,
            bundle_path: Path::new("/var/lib/irohnet/bundle.signed"),
            status_socket_path: Path::new("/run/irohnet/status.sock"),
            dns_tld: None,
            require_relay_v3: true,
            relay_auth_token: None,
        })
        .unwrap();
        assert!(!without_dev.contains("dev_name"));
        let parsed = NodeConfig::from_toml_str(&without_dev).unwrap();
        assert_eq!(parsed.dev_name, None);
    }

    #[test]
    fn default_named_tun_handles_single_and_multi_and_clamps_to_ifnamsiz() {
        assert_eq!(default_named_tun_for_multi(None), "irohnet");
        assert_eq!(default_named_tun_for_multi(Some("work")), "iroh-work");
        assert_eq!(
            default_named_tun_for_multi(Some("matterfi")),
            "iroh-matterfi"
        );
        let clamped = default_named_tun_for_multi(Some("very-long-mesh-name"));
        assert!(clamped.len() <= 15, "got {clamped:?}");
        assert!(clamped.starts_with("iroh-"));
        assert!(!clamped.ends_with('-'));
        #[cfg(target_os = "macos")]
        assert_eq!(default_join_dev_name(None), None);
        #[cfg(any(target_os = "linux", target_os = "windows"))]
        assert_eq!(default_join_dev_name(None).as_deref(), Some("irohnet"));
    }

    #[test]
    fn validate_dev_name_rejects_invalid_names() {
        assert_eq!(validate_dev_name("iroh0").unwrap(), "iroh0");
        assert_eq!(validate_dev_name(" iroh-work ").unwrap(), "iroh-work");
        assert!(validate_dev_name("").is_err());
        assert!(validate_dev_name("   ").is_err());
        assert!(validate_dev_name("bad/name").is_err());
        assert!(validate_dev_name("bad\\name").is_err());
        assert!(validate_dev_name("bad\nname").is_err());
        #[cfg(unix)]
        assert!(validate_dev_name("bad name").is_err());
        #[cfg(target_os = "linux")]
        assert!(validate_dev_name("interface-name-too-long").is_err());
    }
}
