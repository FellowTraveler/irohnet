//! Validation, bundle loading, banner rendering, and interactive approval helpers for `irohnet invite`.

use std::{
    fs,
    io::{self, Write as _},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use easytier_iroh::{
    bundle::{BundlePayload, SignedBundle},
    bundle_store::atomic_write,
    invite::InviteServer,
};
use iroh::PublicKey;
use tokio::io::{AsyncBufReadExt as _, BufReader};

use crate::invite_cmd::InviteArgs;

/// Whether `--bundle-toml` points to an unsigned `bundle.toml` or an already-signed bundle file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BundleSourceKind {
    UnsignedToml,
    Signed,
}

/// Loads a bundle payload from either an unsigned `bundle.toml` or a verified
/// signed bundle (`bundle.signed` / `bundle.toml.signed`).
pub(crate) fn load_bundle_source(
    path: &Path,
    admin_pubkey: PublicKey,
) -> anyhow::Result<(BundleSourceKind, BundlePayload)> {
    let raw = fs::read(path).with_context(|| {
        format!(
            "failed to read {} (pass --bundle-toml / --bundle to specify a path)",
            path.display()
        )
    })?;
    if let Ok(signed) = SignedBundle::verify_bytes(&raw, &admin_pubkey) {
        return Ok((BundleSourceKind::Signed, signed.payload().clone()));
    }
    let raw_str = std::str::from_utf8(&raw).with_context(|| {
        format!(
            "{} is neither valid UTF-8 nor a valid signed bundle",
            path.display()
        )
    })?;
    // If the file looks like a signed envelope (`signature =` + `payload =`), surface
    // the exact signature verification error rather than a confusing unknown-field TOML error.
    if raw_str.contains("signature") && raw_str.contains("payload") {
        SignedBundle::verify_bytes(&raw, &admin_pubkey).with_context(|| {
            format!(
                "signed bundle {} failed verification against admin key {admin_pubkey}",
                path.display()
            )
        })?;
    }
    let payload = BundlePayload::from_toml_str(raw_str)?;
    Ok((BundleSourceKind::UnsignedToml, payload))
}

pub(crate) fn read_secret_arg(
    inline: Option<&str>,
    file: Option<&Path>,
    label: &str,
) -> anyhow::Result<Option<String>> {
    match (inline, file) {
        (Some(val), _) => {
            ensure!(!val.is_empty(), "{label} must not be empty");
            Ok(Some(val.to_owned()))
        }
        (None, Some(path)) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read {label} file {}", path.display()))?;
            let trimmed = raw.trim().to_owned();
            ensure!(
                !trimmed.is_empty(),
                "{label} file {} is empty",
                path.display()
            );
            Ok(Some(trimmed))
        }
        (None, None) => Ok(None),
    }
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

pub(crate) fn warn_if_unwritable(path: &Path, flag_desc: &str) {
    let dir = path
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
            "note: {flag_desc} destination {} is not currently writable ({err}); enrollment will still succeed and print a sudo install command.",
            path.display()
        );
    } else {
        let _ = fs::remove_file(&probe);
    }
}

pub(crate) fn persist_signed_output(
    signed_bytes: &[u8],
    out_path: &Path,
    push_path: Option<&Path>,
    in_place_signed: bool,
    fallback_path: Option<&Path>,
) -> anyhow::Result<(bool, bool)> {
    let primary_ok = match atomic_write(out_path, signed_bytes) {
        Ok(()) => true,
        Err(err) if in_place_signed => {
            if let Some(fb) = fallback_path
                && fb != out_path
                && atomic_write(fb, signed_bytes).is_ok()
            {
                eprintln!(
                    "warning: could not update signed bundle {} in place ({err}); saved copy to {} — install with:\n  sudo install -m 0644 {} {}",
                    out_path.display(),
                    fb.display(),
                    fb.display(),
                    out_path.display()
                );
            } else {
                eprintln!(
                    "warning: could not update signed bundle {} in place ({err}); re-run with write access or --bundle-out.",
                    out_path.display()
                );
            }
            false
        }
        Err(err) => return Err(err),
    };
    let mut pushed_ok = false;
    if let Some(push) = push_path
        && push != out_path
    {
        match atomic_write(push, signed_bytes) {
            Ok(()) => pushed_ok = true,
            Err(err) => {
                eprintln!(
                    "warning: could not push signed bundle to {} ({err}); run manually:\n  sudo install -m 0644 {} {}",
                    push.display(),
                    out_path.display(),
                    push.display()
                );
            }
        }
    }
    Ok((primary_ok, pushed_ok))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn print_invite_banner(
    server: &InviteServer,
    network_name: &str,
    admin_pubkey: PublicKey,
    suggested_name: Option<&str>,
    timeout_secs: u64,
    max_uses: usize,
    has_psk: bool,
    args: &InviteArgs,
) -> anyhow::Result<()> {
    let uri = server.invite().encode_uri()?;
    let uses_label = match max_uses {
        0 => "unlimited (until timeout)".to_owned(),
        1 => "1 (single-use)".to_owned(),
        n => format!("{n} (batch)"),
    };
    println!();
    println!("=== irohnet device invite ===");
    println!("network:      {network_name}");
    println!("admin_pubkey: {admin_pubkey}");
    if let Some(name) = suggested_name {
        println!("device_name:  {name}");
    }
    if !args.tags.is_empty() {
        println!("tags:         {:?}", args.tags);
    }
    println!("max_uses:     {uses_label}");
    println!(
        "approval:     {}",
        if has_psk {
            "auto-approve on matching --psk (PSK omitted from URI/QR)"
        } else if args.auto_approve {
            "auto-approve (no PSK)"
        } else {
            "interactive [y/N]"
        }
    );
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
    println!("expires_in:   {timeout_secs}s");
    println!();
    if !args.no_qr {
        let qr = server.invite().render_qr_terminal(args.invert_qr)?;
        print!("{qr}");
        println!();
    }
    let psk_flag = if has_psk {
        " --psk-file /path/to/psk.txt"
    } else {
        ""
    };
    println!("Invite URI:");
    println!("  {uri}");
    println!();
    println!(
        "Run this on the new device (paste the URI on stdin to keep secrets out of shell history/ps):"
    );
    println!("  sudo irohnet join{psk_flag} -");
    println!("  # or pass directly if your shell history is disabled:");
    println!("  sudo irohnet join{psk_flag} '{uri}'");
    println!();
    println!("Waiting for device(s) to connect (Ctrl-C to stop)...");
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
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("irohnet-admin")
}

#[cfg(test)]
mod tests {
    use easytier_iroh::bundle::{BundleDevice, BundlePayload, SignedBundle};
    use iroh::SecretKey;

    use super::*;

    fn sample_payload(serial: u64) -> BundlePayload {
        BundlePayload {
            version: 1,
            serial,
            network_name: "corp".to_owned(),
            subnet: "10.77.0.0/16".parse().unwrap(),
            relay_urls: Vec::new(),
            devices: vec![BundleDevice {
                name: "node-a".to_owned(),
                endpoint_id: SecretKey::generate().public(),
                ipv4: Ipv4Addr::new(10, 77, 0, 1),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            }],
            policy: Default::default(),
            dns: Default::default(),
            expires_at: None,
        }
    }

    #[test]
    fn load_bundle_source_auto_detects_unsigned_and_signed_and_rejects_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let admin = SecretKey::generate();
        let wrong = SecretKey::generate();
        let payload = sample_payload(3);

        let toml_path = dir.path().join("bundle.toml");
        fs::write(&toml_path, toml::to_string_pretty(&payload).unwrap()).unwrap();
        let (kind, loaded) = load_bundle_source(&toml_path, admin.public()).unwrap();
        assert_eq!(kind, BundleSourceKind::UnsignedToml);
        assert_eq!(loaded.serial, 3);

        let signed = SignedBundle::sign(&payload, &admin).unwrap();
        let signed_path = dir.path().join("bundle.signed");
        fs::write(&signed_path, signed.raw_bytes()).unwrap();
        let (kind, loaded) = load_bundle_source(&signed_path, admin.public()).unwrap();
        assert_eq!(kind, BundleSourceKind::Signed);
        assert_eq!(loaded.serial, 3);

        // Wrong admin key must fail verification cleanly instead of parsing as unsigned TOML.
        assert!(load_bundle_source(&signed_path, wrong.public()).is_err());
    }

    #[test]
    fn persist_signed_output_updates_signed_bundle_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let admin = SecretKey::generate();
        let path = dir.path().join("bundle.signed");
        let s1 = SignedBundle::sign(&sample_payload(1), &admin).unwrap();
        let s2 = SignedBundle::sign(&sample_payload(2), &admin).unwrap();
        fs::write(&path, s1.raw_bytes()).unwrap();

        let (primary_ok, pushed_ok) =
            persist_signed_output(s2.raw_bytes(), &path, None, true, None).unwrap();
        assert!(primary_ok);
        assert!(!pushed_ok);

        let (kind, reloaded) = load_bundle_source(&path, admin.public()).unwrap();
        assert_eq!(kind, BundleSourceKind::Signed);
        assert_eq!(reloaded.serial, 2);
    }
}
