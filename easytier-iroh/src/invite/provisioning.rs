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

/// Generates a clean, properly TOML-escaped `node.toml` configuration for a newly enrolled device.
///
/// When `dns_tld` is `None`, the node omits `dns_tld` from `node.toml` so it
/// automatically defaults to `network_name` from `bundle.signed`.
pub fn generate_node_toml(
    admin_pubkey: PublicKey,
    key_path: &Path,
    bundle_path: &Path,
    status_socket_path: &Path,
    dns_tld: Option<&str>,
    require_relay_v3: bool,
    relay_auth_token: Option<&str>,
) -> anyhow::Result<String> {
    let doc = GeneratedNodeToml {
        key_path: key_path.display().to_string(),
        admin_pubkey: admin_pubkey.to_string(),
        bundle_path: bundle_path.display().to_string(),
        status_socket_path: status_socket_path.display().to_string(),
        require_relay_v3,
        relay_auth_token: relay_auth_token.map(str::to_owned),
        mdns: MdnsMode::Listen,
        exclude_cidrs: vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
        dns_listen_addr: "127.0.0.1:10053",
        dns_tld: dns_tld.map(str::to_owned),
        accept_routes: true,
    };
    let body = toml::to_string_pretty(&doc).context("failed to serialize generated node.toml")?;
    Ok(format!("# Generated by `irohnet join`\n{body}"))
}

/// Returns the current Unix epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
