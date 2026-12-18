//! `irohnet join` command: join a mesh via a one-time `irohnet://invite/...` link.

use std::{
    fmt, fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail, ensure};
use clap::Args;
use easytier_iroh::{
    bundle::{BundleStore, validate_device_name},
    bundle_store::{atomic_write, atomic_write_with_mode},
    invite::{
        InviteToken, generate_node_toml, join_with_invite_psk, now_unix_secs, sanitize_device_name,
    },
    key_store::load_or_create_and_lock,
    status::DEFAULT_STATUS_SOCKET,
};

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
    #[arg(long, default_value = DEFAULT_STATUS_SOCKET)]
    pub status_socket: PathBuf,

    /// Require relay protocol v3 (`require_relay_v3 = true`, default when relays are configured).
    #[arg(long)]
    pub require_relay_v3: bool,

    /// Allow relay protocol v2 fallback (`require_relay_v3 = false`) for legacy relays.
    #[arg(long, conflicts_with = "require_relay_v3")]
    pub allow_relay_v2: bool,

    /// Overwrite an existing configured node.toml in `--out-dir`.
    #[arg(long)]
    pub force: bool,

    /// Out-of-band pre-shared key matching `irohnet invite --psk` (or set IROHNET_INVITE_PSK).
    #[arg(
        long,
        env = "IROHNET_INVITE_PSK",
        hide_env_values = true,
        conflicts_with = "psk_file"
    )]
    pub psk: Option<String>,

    /// Path to a file containing the out-of-band invite PSK (avoids exposing it in CLI argv).
    #[arg(long, conflicts_with = "psk")]
    pub psk_file: Option<PathBuf>,
}

impl fmt::Debug for JoinArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinArgs")
            .field("invite_uri", &"<redacted>")
            .field("out_dir", &self.out_dir)
            .field("name", &self.name)
            .field("status_socket", &self.status_socket)
            .field("require_relay_v3", &self.require_relay_v3)
            .field("allow_relay_v2", &self.allow_relay_v2)
            .field("force", &self.force)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .finish()
    }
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

    // Check expiry BEFORE creating --out-dir or generating device.key.
    ensure!(
        !invite.is_expired_at(now_unix_secs()),
        "invite link has expired; ask the admin to generate a fresh invite"
    );

    let key_path = args.out_dir.join("device.key");
    let bundle_path = args.out_dir.join("bundle.signed");
    let node_toml_path = args.out_dir.join("node.toml");

    if node_toml_path.exists() && !args.force && !is_unedited_template(&node_toml_path) {
        bail!(
            "{} already exists (pass --force to overwrite)",
            node_toml_path.display()
        );
    }

    let hostname = match args.name {
        Some(raw) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if validate_device_name(&trimmed).is_ok() {
                trimmed
            } else {
                sanitize_device_name(&raw)?
            }
        }
        None => match &invite.suggested_name {
            Some(suggested) => {
                let trimmed = suggested.trim().to_ascii_lowercase();
                if validate_device_name(&trimmed).is_ok() {
                    trimmed
                } else {
                    sanitize_device_name(suggested)?
                }
            }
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

    let device_key = load_or_create_and_lock(&key_path).with_context(|| {
        format!(
            "failed to load or create {} (try running with sudo or pass --out-dir)",
            key_path.display()
        )
    })?;
    let local_id = device_key.endpoint_id();

    println!("Joining network {:?}...", invite.network_name);
    println!("  endpoint_id:  {local_id}");
    println!("  hostname:     {hostname}");
    println!("  admin_pubkey: {}", invite.admin_pubkey);
    println!("Connecting to inviter and waiting for admin approval...");

    let psk = match (&args.psk, &args.psk_file) {
        (Some(val), _) => {
            ensure!(!val.is_empty(), "invite PSK must not be empty");
            Some(val.clone())
        }
        (None, Some(path)) => {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read invite PSK file {}", path.display()))?;
            let trimmed = raw.trim().to_owned();
            ensure!(
                !trimmed.is_empty(),
                "invite PSK file {} is empty",
                path.display()
            );
            Some(trimmed)
        }
        (None, None) => None,
    };

    let outcome = join_with_invite_psk(
        &invite,
        device_key.secret_key().clone(),
        &hostname,
        psk.as_deref(),
    )
    .await?;

    atomic_write(&bundle_path, outcome.signed_bundle.raw_bytes())?;
    let serial_path = BundleStore::default_serial_state_path(&bundle_path);
    atomic_write(
        &serial_path,
        format!("{}\n", outcome.signed_bundle.serial()).as_bytes(),
    )?;

    let has_relays = !outcome.signed_bundle.payload().relay_urls.is_empty();
    let require_relay_v3 = if args.allow_relay_v2 {
        false
    } else if args.require_relay_v3 {
        true
    } else {
        has_relays
    };

    let bundle_net_lower = outcome
        .signed_bundle
        .payload()
        .network_name
        .trim()
        .to_ascii_lowercase();
    let explicit_dns_tld =
        (outcome.dns_tld != bundle_net_lower).then_some(outcome.dns_tld.as_str());
    let node_toml = generate_node_toml(
        invite.admin_pubkey,
        &key_path,
        &bundle_path,
        &args.status_socket,
        explicit_dns_tld,
        require_relay_v3,
        invite.relay_auth_token.as_deref(),
    )?;
    let node_toml_mode = if invite.relay_auth_token.is_some() {
        0o600
    } else {
        0o644
    };
    atomic_write_with_mode(&node_toml_path, node_toml.as_bytes(), node_toml_mode)?;
    drop(device_key);

    print_join_success(&invite, &outcome, &key_path, &bundle_path, &node_toml_path);
    Ok(())
}

/// Returns `true` when `node.toml` is still an unedited installer template
/// containing the `<ADMIN_PUBKEY>` placeholder so `irohnet join` doesn't deadlock.
fn is_unedited_template(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains("<ADMIN_PUBKEY>"))
        .unwrap_or(false)
}

fn print_join_success(
    invite: &InviteToken,
    outcome: &easytier_iroh::invite::JoinOutcome,
    key_path: &Path,
    bundle_path: &Path,
    node_toml_path: &Path,
) {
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
    println!("Next steps:");
    println!(
        "  1. Start foreground test: sudo irohnet up --config {}",
        node_toml_path.display()
    );
    #[cfg(target_os = "macos")]
    println!("     Or start LaunchDaemon: sudo launchctl kickstart -k system/com.irohnet.daemon");
    #[cfg(target_os = "linux")]
    println!(
        "     Or for systemd service: sudo chown -R irohnet:irohnet /etc/irohnet && sudo systemctl enable --now irohnet"
    );
    println!(
        "  2. Configure .{} DNS:     irohnet dns resolver-config --config {}",
        outcome.dns_tld,
        node_toml_path.display()
    );
}
