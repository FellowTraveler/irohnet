//! Validation, banner rendering, and interactive approval helpers for `irohnet invite`.

use std::{
    fs,
    io::{self, Write as _},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use easytier_iroh::{bundle::BundlePayload, invite::InviteServer};
use tokio::io::{AsyncBufReadExt as _, BufReader};

use crate::invite_cmd::InviteArgs;

pub(crate) fn read_bundle_payload(path: &Path) -> anyhow::Result<BundlePayload> {
    let raw_toml = fs::read_to_string(path).with_context(|| {
        format!(
            "failed to read {} (pass --bundle-toml to specify a path)",
            path.display()
        )
    })?;
    BundlePayload::from_toml_str(&raw_toml)
}

pub(crate) fn preflight_tags(tags: &[String]) -> anyhow::Result<()> {
    for tag in tags {
        let valid = (1..=32).contains(&tag.len())
            && tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        ensure!(
            valid,
            "invalid --tag {tag:?}: use 1..=32 lowercase ASCII letters, digits, '-' or '_'"
        );
    }
    Ok(())
}

pub(crate) fn validate_requested_ip(
    payload: &BundlePayload,
    ip: Ipv4Addr,
    bundle_toml_path: &Path,
) -> anyhow::Result<()> {
    let net_addr = payload.subnet.first_address();
    let bcast_addr = payload.subnet.last_address();
    ensure!(
        payload.subnet.contains(&ip) && ip != net_addr && ip != bcast_addr,
        "--ip {ip} is not a valid host address inside subnet {}",
        payload.subnet
    );
    ensure!(
        !payload.devices.iter().any(|d| d.ipv4 == ip),
        "--ip {ip} is already assigned in {}",
        bundle_toml_path.display()
    );
    Ok(())
}

pub(crate) fn warn_if_push_unwritable(push_path: &Path) {
    let dir = push_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let probe = dir.join(".irohnet-write-check");
    if let Err(err) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        eprintln!(
            "note: --push-bundle destination {} is not currently writable ({err}); enrollment will still succeed and print a sudo install command.",
            push_path.display()
        );
    } else {
        let _ = fs::remove_file(&probe);
    }
}

pub(crate) fn print_invite_banner(
    server: &InviteServer,
    network_name: &str,
    admin_pubkey: iroh::PublicKey,
    suggested_name: Option<&str>,
    args: &InviteArgs,
) -> anyhow::Result<()> {
    let uri = server.invite().encode_uri()?;
    println!();
    println!("=== irohnet one-time device invite ===");
    println!("network:      {network_name}");
    println!("admin_pubkey: {admin_pubkey}");
    if let Some(name) = suggested_name {
        println!("device_name:  {name}");
    }
    if !args.tags.is_empty() {
        println!("tags:         {:?}", args.tags);
    }
    println!(
        "relay_status: {}",
        if server.invite().relay_urls.is_empty() {
            "disabled (LAN direct only)"
        } else if server.relay_online() {
            "connected"
        } else {
            "OFFLINE (relay unreachable or allowlist-restricted; LAN direct hints included)"
        }
    );
    if !server.invite().direct_addrs.is_empty() {
        println!("direct_hints: {}", server.invite().direct_addrs.len());
    }
    println!("expires_in:   {}s", args.ttl);
    println!();
    if !args.no_qr {
        let qr = server.invite().render_qr_terminal(args.invert_qr)?;
        print!("{qr}");
        println!();
    }
    println!("Run this on the new device:");
    println!("  sudo irohnet join '{uri}'");
    println!("  # or via stdin (keeps invite secret out of shell history/ps):");
    println!("  printf '%s\\n' '{uri}' | sudo irohnet join -");
    println!();
    println!("Waiting for device to connect (Ctrl-C to cancel)...");
    Ok(())
}

pub(crate) async fn prompt_approval(
    name: &str,
    endpoint_id: iroh::EndpointId,
    ipv4: Ipv4Addr,
    tags: &[String],
    serial: u64,
) -> anyhow::Result<bool> {
    println!();
    println!("Incoming join request:");
    println!("  device_name: {name}");
    println!("  endpoint_id: {endpoint_id}");
    println!("  assign_ipv4: {ipv4}");
    println!("  tags:        {tags:?}");
    println!("  next_serial: {serial}");
    print!("Approve enrollment? [y/N] ");
    io::stdout().flush().ok();

    let mut reader = BufReader::new(tokio::io::stdin());
    let mut answer = String::new();
    reader
        .read_line(&mut answer)
        .await
        .context("failed reading approval response")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub(crate) fn default_admin_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("irohnet-admin")
}
