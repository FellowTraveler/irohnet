//! `irohnet invite` command: live one-time invite link & QR code device enrollment.

use std::{
    fs,
    io::{self, Write as _},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, bail, ensure};
use clap::Args;
use easytier_iroh::{
    bundle::{BundleDevice, BundlePayload, SignedBundle},
    bundle_store::atomic_write,
    dns::validate_dns_tld,
    invite::{
        ApprovalDecision, DEFAULT_INVITE_TTL_SECS, InviteServer, InviteServerConfig,
        next_available_ipv4, sanitize_device_name,
    },
    key_store::{load_and_lock, read_endpoint_id},
};
use iroh::RelayUrl;
use tokio::io::{AsyncBufReadExt as _, BufReader};

#[derive(Args, Debug)]
pub struct InviteArgs {
    /// Path to the offline 0600 admin secret key (default: ~/.config/irohnet-admin/admin.key).
    #[arg(long)]
    pub admin_key: Option<PathBuf>,

    /// Path to the unsigned bundle.toml file (default: ~/.config/irohnet-admin/bundle.toml).
    #[arg(long)]
    pub bundle_toml: Option<PathBuf>,

    /// Output path for the newly signed bundle (default: sibling bundle.signed next to bundle.toml).
    #[arg(long)]
    pub bundle_out: Option<PathBuf>,

    /// Optional extra path to also copy the signed bundle to (e.g. /etc/irohnet/bundle.signed)
    /// so a running local daemon reloads and gossips it immediately.
    #[arg(long)]
    pub push_bundle: Option<PathBuf>,

    /// Pre-assign a specific device name (default: use the joining device's hostname).
    #[arg(long)]
    pub name: Option<String>,

    /// Pre-assign a specific IPv4 inside the mesh subnet (default: next unused IPv4).
    #[arg(long)]
    pub ip: Option<Ipv4Addr>,

    /// Policy tags to assign to the new device (repeatable, e.g. --tag workstations).
    #[arg(long = "tag")]
    pub tags: Vec<String>,

    /// DNS TLD configured in the generated node.toml on the joining device.
    #[arg(long, default_value = "mesh")]
    pub dns_tld: String,

    /// Invite expiration in seconds (default: 600 = 10 minutes).
    #[arg(long, default_value_t = DEFAULT_INVITE_TTL_SECS)]
    pub ttl: u64,

    /// Override relay URLs for this invite session (default: relay_urls from bundle.toml).
    #[arg(long = "relay")]
    pub relays: Vec<RelayUrl>,

    /// Optional direct socket address hint(s) (useful for relay-less LAN invites).
    #[arg(long = "direct-addr")]
    pub direct_addrs: Vec<SocketAddr>,

    /// Suppress terminal QR code output and print only the invite link.
    #[arg(long)]
    pub no_qr: bool,

    /// Invert QR code foreground/background (use on dark-background terminals).
    #[arg(long)]
    pub invert_qr: bool,

    /// Approve the joining device automatically without prompting [y/N].
    #[arg(long)]
    pub auto_approve: bool,
}

pub async fn cmd_invite(args: InviteArgs) -> anyhow::Result<()> {
    let admin_dir = default_admin_dir();
    let admin_key_path = args
        .admin_key
        .clone()
        .unwrap_or_else(|| admin_dir.join("admin.key"));
    let bundle_toml_path = args
        .bundle_toml
        .clone()
        .unwrap_or_else(|| admin_dir.join("bundle.toml"));
    let bundle_out_path = args.bundle_out.clone().unwrap_or_else(|| {
        bundle_toml_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("bundle.signed")
    });

    ensure!(args.ttl >= 10, "--ttl must be at least 10 seconds");
    validate_dns_tld(&args.dns_tld)?;
    preflight_tags(&args.tags)?;

    // Validate admin key accessibility at startup without holding flock across the TTL wait.
    let admin_pubkey = read_endpoint_id(&admin_key_path).with_context(|| {
        format!(
            "failed to read admin key at {} (pass --admin-key to specify a path)",
            admin_key_path.display()
        )
    })?;
    let initial_payload = read_bundle_payload(&bundle_toml_path)?;

    let suggested_name = match &args.name {
        Some(raw) => {
            let clean = sanitize_device_name(raw)?;
            ensure!(
                !initial_payload.devices.iter().any(|d| d.name == clean),
                "--name {clean:?} is already assigned in {}",
                bundle_toml_path.display()
            );
            Some(clean)
        }
        None => None,
    };

    if let Some(ip) = args.ip {
        validate_requested_ip(&initial_payload, ip, &bundle_toml_path)?;
    } else {
        let _ = next_available_ipv4(&initial_payload)?;
    }

    if let Some(ref push_path) = args.push_bundle {
        warn_if_push_unwritable(push_path);
    }

    let relay_urls = if args.relays.is_empty() {
        initial_payload.relay_urls.clone()
    } else {
        args.relays.clone()
    };

    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey,
        network_name: initial_payload.network_name.clone(),
        suggested_name: suggested_name.clone(),
        relay_urls: relay_urls.clone(),
        direct_addrs: args.direct_addrs.clone(),
        bind_addr: None,
        ttl: Duration::from_secs(args.ttl),
    })
    .await?;

    print_invite_banner(
        &server,
        &initial_payload.network_name,
        admin_pubkey,
        suggested_name.as_deref(),
        &args,
    )?;

    let auto_approve = args.auto_approve;
    let fixed_name = suggested_name;
    let fixed_ip = args.ip;
    let tags = args.tags;
    let dns_tld = args.dns_tld;
    let push_bundle = args.push_bundle;
    let pending_commit: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));

    let enrolled = tokio::select! {
        res = server.accept_one_async(|pending| {
            let fixed_name = fixed_name.clone();
            let tags = tags.clone();
            let dns_tld = dns_tld.clone();
            let admin_key_path = admin_key_path.clone();
            let bundle_toml_path = bundle_toml_path.clone();
            let pending_commit = pending_commit.clone();

            async move {
                // Re-read the latest bundle.toml on disk at approval time so concurrent
                // admin edits during a long invite wait are never overwritten.
                let current_payload = read_bundle_payload(&bundle_toml_path)?;

                // Idempotent re-enrollment: if this endpoint_id is already enrolled,
                // re-sign/re-deliver the current bundle instead of locking the friend out.
                if let Some(existing) = current_payload.device_by_id(&pending.endpoint_id) {
                    if !auto_approve {
                        let ok = prompt_approval(
                            &format!("{} (re-deliver existing)", existing.name),
                            pending.endpoint_id,
                            existing.ipv4,
                            &existing.tags,
                            current_payload.serial,
                        )
                        .await?;
                        if !ok {
                            return Ok(ApprovalDecision::Reject {
                                reason: "admin declined re-delivery".to_owned(),
                            });
                        }
                    }
                    let admin_key = load_and_lock(&admin_key_path)?;
                    let signed = SignedBundle::sign(&current_payload, admin_key.secret_key())?;
                    return Ok(ApprovalDecision::Approve {
                        signed_bundle: Box::new(signed),
                        assigned_name: existing.name.clone(),
                        assigned_ipv4: existing.ipv4,
                        dns_tld,
                    });
                }

                let assigned_name = match fixed_name {
                    Some(name) => name,
                    None => sanitize_device_name(&pending.requested_hostname)?,
                };
                if current_payload.devices.iter().any(|d| d.name == assigned_name) {
                    return Ok(ApprovalDecision::Reject {
                        reason: format!(
                            "device name {assigned_name:?} is already in use; retry with --name"
                        ),
                    });
                }
                let assigned_ipv4 = match fixed_ip {
                    Some(ip) => ip,
                    None => next_available_ipv4(&current_payload)?,
                };
                let next_serial = current_payload.serial.saturating_add(1);

                if !auto_approve {
                    let ok = prompt_approval(
                        &assigned_name,
                        pending.endpoint_id,
                        assigned_ipv4,
                        &tags,
                        next_serial,
                    )
                    .await?;
                    if !ok {
                        return Ok(ApprovalDecision::Reject {
                            reason: "admin declined enrollment".to_owned(),
                        });
                    }
                }

                let mut updated = current_payload;
                updated.serial = next_serial;
                updated.devices.push(BundleDevice {
                    name: assigned_name.clone(),
                    endpoint_id: pending.endpoint_id,
                    ipv4: assigned_ipv4,
                    tags,
                    direct_addrs: Vec::new(),
                    advertise_routes: Vec::new(),
                    exit_node: false,
                });
                updated.validate()?;

                let updated_toml = toml::to_string_pretty(&updated)
                    .context("failed to serialize updated bundle.toml")?;
                let admin_key = load_and_lock(&admin_key_path)?;
                let signed = SignedBundle::sign(&updated, admin_key.secret_key())?;
                *pending_commit.lock().unwrap_or_else(|e| e.into_inner()) = Some(updated_toml);

                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(signed),
                    assigned_name,
                    assigned_ipv4,
                    dns_tld,
                })
            }
        }) => res?,
        _ = tokio::signal::ctrl_c() => {
            bail!("invite cancelled by user");
        }
    };

    // Commit bundle.toml and bundle.signed ONLY AFTER verified QUIC delivery succeeded.
    if let Some(updated_toml) = pending_commit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        atomic_write(&bundle_toml_path, updated_toml.as_bytes())?;
    }
    atomic_write(&bundle_out_path, enrolled.signed_bundle.raw_bytes())?;

    let mut pushed_ok = false;
    if let Some(ref push_path) = push_bundle {
        match atomic_write(push_path, enrolled.signed_bundle.raw_bytes()) {
            Ok(()) => pushed_ok = true,
            Err(err) => {
                eprintln!(
                    "warning: could not push signed bundle to {} ({err}); run manually:\n  sudo install -m 0644 {} {}",
                    push_path.display(),
                    bundle_out_path.display(),
                    push_path.display()
                );
            }
        }
    }

    println!();
    println!("Enrolled device successfully!");
    println!("  device_name: {}", enrolled.name);
    println!("  endpoint_id: {}", enrolled.endpoint_id);
    println!("  ipv4:        {}", enrolled.ipv4);
    println!("  serial:      {}", enrolled.serial);
    println!("  bundle_toml: {}", bundle_toml_path.display());
    println!("  signed_out:  {}", bundle_out_path.display());
    if pushed_ok && let Some(ref push_path) = push_bundle {
        println!("  pushed_to:   {}", push_path.display());
    } else if push_bundle.is_none() {
        println!();
        println!(
            "Next step: copy {} to any running node's /etc/irohnet/bundle.signed:\n  sudo install -m 0644 {} /etc/irohnet/bundle.signed",
            bundle_out_path.display(),
            bundle_out_path.display(),
        );
    }
    Ok(())
}

fn read_bundle_payload(path: &Path) -> anyhow::Result<BundlePayload> {
    let raw_toml = fs::read_to_string(path).with_context(|| {
        format!(
            "failed to read {} (pass --bundle-toml to specify a path)",
            path.display()
        )
    })?;
    BundlePayload::from_toml_str(&raw_toml)
}

fn preflight_tags(tags: &[String]) -> anyhow::Result<()> {
    for tag in tags {
        let valid = !tag.is_empty()
            && tag.len() <= 63
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        ensure!(
            valid,
            "invalid --tag {tag:?}: use 1..=63 ASCII letters, digits, '-' or '_'"
        );
    }
    Ok(())
}

fn validate_requested_ip(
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

fn warn_if_push_unwritable(push_path: &Path) {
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

fn print_invite_banner(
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

async fn prompt_approval(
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

fn default_admin_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("irohnet-admin")
}
