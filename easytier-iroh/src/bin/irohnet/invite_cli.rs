//! One-time invite link & QR code CLI commands (`irohnet invite` and `irohnet join`).

use std::{
    fmt, fs,
    io::{self, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context as _, anyhow, bail, ensure};
use clap::Args;
use easytier_iroh::{
    bundle::{BundleDevice, BundlePayload, BundleStore, SignedBundle},
    bundle_store::atomic_write,
    dns::validate_dns_tld,
    invite::{
        ApprovalDecision, DEFAULT_INVITE_TTL_SECS, InviteServer, InviteServerConfig, InviteToken,
        generate_node_toml, join_with_invite, next_available_ipv4, sanitize_device_name,
    },
    key_store::{load_and_lock, load_or_create_and_lock},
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

#[derive(Args)]
pub struct JoinArgs {
    /// Invite link (`irohnet://invite/...`), or `-` to read it from stdin (avoids exposing the
    /// one-time invite secret in process listings or shell history).
    pub invite_uri: String,

    /// Directory to store device.key, bundle.signed, and node.toml.
    #[arg(long, default_value = "/etc/irohnet")]
    pub out_dir: PathBuf,

    /// Override device hostname advertised to the admin (default: invite name or OS hostname).
    #[arg(long)]
    pub name: Option<String>,

    /// Unix socket path written into node.toml for `meshctl status`.
    #[arg(long, default_value = "/var/run/irohnet.sock")]
    pub status_socket: PathBuf,

    /// Set `require_relay_v3 = true` in the generated node.toml.
    #[arg(long)]
    pub require_relay_v3: bool,

    /// Overwrite an existing node.toml in `--out-dir`.
    #[arg(long)]
    pub force: bool,
}

impl fmt::Debug for JoinArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinArgs")
            .field("invite_uri", &"<redacted>")
            .field("out_dir", &self.out_dir)
            .field("name", &self.name)
            .field("status_socket", &self.status_socket)
            .field("require_relay_v3", &self.require_relay_v3)
            .field("force", &self.force)
            .finish()
    }
}

pub async fn cmd_invite(args: InviteArgs) -> anyhow::Result<()> {
    let admin_dir = default_admin_dir();
    let admin_key_path = args
        .admin_key
        .unwrap_or_else(|| admin_dir.join("admin.key"));
    let bundle_toml_path = args
        .bundle_toml
        .unwrap_or_else(|| admin_dir.join("bundle.toml"));
    let bundle_out_path = args.bundle_out.unwrap_or_else(|| {
        bundle_toml_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("bundle.signed")
    });

    ensure!(args.ttl >= 10, "--ttl must be at least 10 seconds");
    validate_dns_tld(&args.dns_tld)?;

    let admin_key = load_and_lock(&admin_key_path).with_context(|| {
        format!(
            "failed to load admin key at {} (pass --admin-key to specify a path)",
            admin_key_path.display()
        )
    })?;
    let raw_toml = fs::read_to_string(&bundle_toml_path).with_context(|| {
        format!(
            "failed to read {} (pass --bundle-toml to specify a path)",
            bundle_toml_path.display()
        )
    })?;
    let payload = BundlePayload::from_toml_str(&raw_toml)?;

    let suggested_name = match &args.name {
        Some(raw) => Some(sanitize_device_name(raw)?),
        None => None,
    };

    if let Some(ip) = args.ip {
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
    }

    let relay_urls = if args.relays.is_empty() {
        payload.relay_urls.clone()
    } else {
        args.relays.clone()
    };

    if relay_urls.is_empty() && args.direct_addrs.is_empty() {
        eprintln!(
            "note: bundle.toml has no relay_urls and no --direct-addr was given; \
             only same-host/LAN direct enrollment will work unless you pass --relay or --direct-addr."
        );
    }

    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.endpoint_id(),
        network_name: payload.network_name.clone(),
        suggested_name: suggested_name.clone(),
        relay_urls,
        direct_addrs: args.direct_addrs.clone(),
        bind_addr: None,
        ttl: Duration::from_secs(args.ttl),
    })
    .await?;

    let uri = server.invite().encode_uri()?;
    println!();
    println!("=== irohnet one-time device invite ===");
    println!("network:      {}", payload.network_name);
    println!("admin_pubkey: {}", admin_key.endpoint_id());
    if let Some(ref name) = suggested_name {
        println!("device_name:  {name}");
    }
    if !args.tags.is_empty() {
        println!("tags:         {:?}", args.tags);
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
    println!();
    println!("Waiting for device to connect (Ctrl-C to cancel)...");

    let auto_approve = args.auto_approve;
    let fixed_name = suggested_name;
    let fixed_ip = args.ip;
    let tags = args.tags;
    let dns_tld = args.dns_tld;
    let push_bundle = args.push_bundle;

    let enrolled = tokio::select! {
        res = server.accept_one_async(|pending| {
            let fixed_name = fixed_name.clone();
            let tags = tags.clone();
            let dns_tld = dns_tld.clone();
            let bundle_toml_path = bundle_toml_path.clone();
            let bundle_out_path = bundle_out_path.clone();
            let push_bundle = push_bundle.clone();
            let admin_secret = admin_key.secret_key().clone();
            let current_payload = payload.clone();
            async move {
                if let Some(existing) = current_payload.device_by_id(&pending.endpoint_id) {
                    return Ok(ApprovalDecision::Reject {
                        reason: format!(
                            "device endpoint_id {} is already enrolled as {:?} ({})",
                            pending.endpoint_id, existing.name, existing.ipv4
                        ),
                    });
                }

                let assigned_name = match &fixed_name {
                    Some(n) => n.clone(),
                    None => sanitize_device_name(&pending.requested_hostname)?,
                };
                if current_payload.device_by_name(&assigned_name).is_some() {
                    return Ok(ApprovalDecision::Reject {
                        reason: format!(
                            "device name {assigned_name:?} is already in use; re-run invite with --name"
                        ),
                    });
                }

                let assigned_ipv4 = match fixed_ip {
                    Some(ip) => ip,
                    None => next_available_ipv4(&current_payload)?,
                };
                let next_serial = current_payload
                    .serial
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("bundle serial overflow"))?;

                println!();
                println!("Incoming join request:");
                println!("  device_name: {assigned_name}");
                println!("  endpoint_id: {}", pending.endpoint_id);
                println!("  assign_ipv4: {assigned_ipv4}");
                println!("  tags:        {tags:?}");
                println!("  new_serial:  {next_serial}");

                if !auto_approve {
                    print!("Approve and sign bundle serial {next_serial}? [y/N]: ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    let mut reader = BufReader::new(tokio::io::stdin());
                    reader.read_line(&mut line).await?;
                    let answer = line.trim().to_ascii_lowercase();
                    if answer != "y" && answer != "yes" {
                        return Ok(ApprovalDecision::Reject {
                            reason: "denied by admin".to_owned(),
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
                let signed = SignedBundle::sign(&updated, &admin_secret)?;

                atomic_write(&bundle_toml_path, updated_toml.as_bytes())?;
                atomic_write(&bundle_out_path, signed.raw_bytes())?;
                if let Some(ref push_path) = push_bundle {
                    atomic_write(push_path, signed.raw_bytes())?;
                }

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

    println!();
    println!("Enrolled device successfully!");
    println!("  device_name: {}", enrolled.name);
    println!("  endpoint_id: {}", enrolled.endpoint_id);
    println!("  ipv4:        {}", enrolled.ipv4);
    println!("  serial:      {}", enrolled.serial);
    println!("  bundle_toml: {}", bundle_toml_path.display());
    println!("  signed_out:  {}", bundle_out_path.display());
    if let Some(ref push_path) = push_bundle {
        println!("  pushed_to:   {}", push_path.display());
    } else {
        println!();
        println!(
            "Tip: copy {} to any running node's /etc/irohnet/bundle.signed (e.g. `sudo install -m 0644 {} /etc/irohnet/bundle.signed`) and the mesh will gossip serial {} to all existing peers automatically.",
            bundle_out_path.display(),
            bundle_out_path.display(),
            enrolled.serial
        );
    }
    Ok(())
}

pub async fn cmd_join(args: JoinArgs) -> anyhow::Result<()> {
    let raw_uri = if args.invite_uri.trim() == "-" {
        let mut buf = String::new();
        io::stdin()
            .take(4096)
            .read_to_string(&mut buf)
            .context("failed reading invite URI from stdin")?;
        buf
    } else {
        args.invite_uri.clone()
    };
    let invite = InviteToken::decode_uri(&raw_uri)?;

    let key_path = args.out_dir.join("device.key");
    let bundle_path = args.out_dir.join("bundle.signed");
    let node_toml_path = args.out_dir.join("node.toml");

    if node_toml_path.exists() && !args.force {
        bail!(
            "{} already exists (pass --force to overwrite)",
            node_toml_path.display()
        );
    }

    let hostname = match args.name {
        Some(raw) => sanitize_device_name(&raw)?,
        None => match &invite.suggested_name {
            Some(suggested) => sanitize_device_name(suggested)?,
            None => {
                let os_host = gethostname::gethostname().to_string_lossy().into_owned();
                sanitize_device_name(&os_host)?
            }
        },
    };

    fs::create_dir_all(&args.out_dir).with_context(|| {
        format!(
            "failed to create {} (try running with sudo or pass --out-dir)",
            args.out_dir.display()
        )
    })?;

    let device_key = load_or_create_and_lock(&key_path)?;
    let local_id = device_key.endpoint_id();

    println!("Joining network {:?}...", invite.network_name);
    println!("  endpoint_id:  {local_id}");
    println!("  hostname:     {hostname}");
    println!("  admin_pubkey: {}", invite.admin_pubkey);
    println!("Connecting to inviter and waiting for admin approval...");

    let outcome = join_with_invite(&invite, device_key.secret_key().clone(), &hostname).await?;

    atomic_write(&bundle_path, outcome.signed_bundle.raw_bytes())?;
    // Reset/initialize the monotonic serial state file so `--force` re-enrollment
    // into a fresh mesh never fails with a stale serial rollback error.
    let serial_path = BundleStore::default_serial_state_path(&bundle_path);
    atomic_write(
        &serial_path,
        format!("{}\n", outcome.signed_bundle.serial()).as_bytes(),
    )?;
    let node_toml = generate_node_toml(
        invite.admin_pubkey,
        &key_path,
        &bundle_path,
        &args.status_socket,
        &outcome.dns_tld,
        args.require_relay_v3,
    );
    atomic_write(&node_toml_path, node_toml.as_bytes())?;
    drop(device_key);

    println!();
    println!("Joined mesh {:?} successfully!", invite.network_name);
    println!(
        "  assigned_name: {}.{}",
        outcome.assigned_name, outcome.dns_tld
    );
    println!("  assigned_ipv4: {}", outcome.assigned_ipv4);
    println!("  bundle_serial: {}", outcome.signed_bundle.serial());
    println!("  device_key:    {}", key_path.display());
    println!("  bundle_signed: {}", bundle_path.display());
    println!("  node_toml:     {}", node_toml_path.display());
    println!();
    println!("Next step — start the daemon:");
    println!("  sudo irohnet up --config {}", node_toml_path.display());
    #[cfg(target_os = "macos")]
    println!("  # or if installed as a LaunchDaemon:");
    #[cfg(target_os = "macos")]
    println!("  sudo launchctl bootstrap system /Library/LaunchDaemons/com.irohnet.daemon.plist");
    #[cfg(target_os = "linux")]
    println!("  # or if installed with systemd:");
    #[cfg(target_os = "linux")]
    println!("  sudo systemctl enable --now irohnet");

    Ok(())
}

fn default_admin_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("irohnet-admin")
}
