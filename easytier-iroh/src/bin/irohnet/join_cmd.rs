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
    config::validate_dev_name,
    invite::{
        InviteToken, NodeTomlOptions, default_join_dev_name, generate_node_toml,
        join_with_invite_psk, now_unix_secs, sanitize_device_name, validate_explicit_device_name,
    },
    key_store::load_or_create_and_lock,
};

use crate::system_install::{
    JoinPaths, SystemAccount, apply_system_permissions, ensure_system_account, plan_join_paths,
};

#[derive(Args)]
pub struct JoinArgs {
    /// Invite link (`irohnet://invite/...`), or `-` to read it from stdin (avoids exposing the
    /// one-time invite secret in process listings or shell history).
    pub invite_uri: String,

    /// Directory to store device.key and node.toml (default: /etc/irohnet, or /etc/irohnet/<multi>).
    #[arg(long)]
    pub out_dir: Option<PathBuf>,

    /// Configure a Linux system service install under this account (created with home in /var/lib/<user> if missing),
    /// placing bundle.signed in the service home directory with systemd-ready ownership and permissions.
    #[arg(long, value_name = "USER")]
    pub system: Option<String>,

    /// Multi-network config instance name (uses /etc/irohnet/<name>, <home>/<name>, and irohnet@<name>.service).
    #[arg(long, value_name = "CONFIG_NAME")]
    pub multi: Option<String>,

    /// Override device hostname advertised to the admin (default: invite name or OS hostname).
    #[arg(long)]
    pub name: Option<String>,

    /// TUN interface name written into node.toml as `dev_name` (default on Linux/Windows: `irohnet`, or `iroh-<multi>`).
    #[arg(long)]
    pub dev_name: Option<String>,

    /// IPC socket/pipe path written into node.toml for `irohnet status`.
    #[arg(long)]
    pub status_socket: Option<PathBuf>,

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
            .field("system", &self.system)
            .field("multi", &self.multi)
            .field("name", &self.name)
            .field("dev_name", &self.dev_name)
            .field("status_socket", &self.status_socket)
            .field("require_relay_v3", &self.require_relay_v3)
            .field("allow_relay_v2", &self.allow_relay_v2)
            .field("force", &self.force)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub async fn cmd_join(args: JoinArgs) -> anyhow::Result<()> {
    let dev_name = match args.dev_name.as_deref() {
        Some(raw) => Some(validate_dev_name(raw)?),
        None => default_join_dev_name(args.multi.as_deref()),
    };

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

    let system_account = match args.system.as_deref() {
        Some(user) => Some(ensure_system_account(user)?),
        None => None,
    };
    let paths = plan_join_paths(
        args.out_dir.as_deref(),
        system_account.as_ref().map(|a| a.home_dir.as_path()),
        args.multi.as_deref(),
        args.status_socket.as_deref(),
    )?;

    if paths.node_toml_path.exists() && !args.force && !is_unedited_template(&paths.node_toml_path)
    {
        bail!(
            "{} already exists (pass --force to overwrite)",
            paths.node_toml_path.display()
        );
    }

    let hostname = match args.name {
        Some(raw) => validate_explicit_device_name(&raw)?,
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

    #[cfg(windows)]
    let perm_hint =
        "run PowerShell as Administrator, stop any running irohnet task, or pass --out-dir";
    #[cfg(not(windows))]
    let perm_hint = "try running with sudo or pass --out-dir";

    fs::create_dir_all(&paths.config_dir).with_context(|| {
        format!(
            "failed to create {} ({perm_hint})",
            paths.config_dir.display()
        )
    })?;
    if paths.state_dir != paths.config_dir {
        fs::create_dir_all(&paths.state_dir).with_context(|| {
            format!(
                "failed to create state directory {}",
                paths.state_dir.display()
            )
        })?;
    }

    let device_key = load_or_create_and_lock(&paths.key_path).with_context(|| {
        format!(
            "failed to load or create {} ({perm_hint})",
            paths.key_path.display()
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

    atomic_write(&paths.bundle_path, outcome.signed_bundle.raw_bytes())?;
    let serial_path = BundleStore::default_serial_state_path(&paths.bundle_path);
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
    let node_toml = generate_node_toml(&NodeTomlOptions {
        admin_pubkey: invite.admin_pubkey,
        key_path: &paths.key_path,
        dev_name: dev_name.as_deref(),
        bundle_path: &paths.bundle_path,
        status_socket_path: &paths.status_socket,
        dns_tld: explicit_dns_tld,
        require_relay_v3,
        relay_auth_token: invite.relay_auth_token.as_deref(),
    })?;
    let node_toml_mode = if system_account.is_some() {
        0o640
    } else if invite.relay_auth_token.is_some() {
        0o600
    } else {
        0o644
    };
    atomic_write_with_mode(&paths.node_toml_path, node_toml.as_bytes(), node_toml_mode)?;
    drop(device_key);

    if let Some(ref account) = system_account {
        apply_system_permissions(account, &paths, &serial_path)?;
    }

    print_join_success(
        &invite,
        &outcome,
        &paths,
        dev_name.as_deref(),
        system_account.as_ref(),
        args.multi.as_deref(),
    );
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
    paths: &JoinPaths,
    dev_name: Option<&str>,
    system_account: Option<&SystemAccount>,
    multi: Option<&str>,
) {
    println!();
    println!("Joined mesh {:?} successfully!", invite.network_name);
    println!(
        "  assigned_name: {}.{}",
        outcome.assigned_name, outcome.dns_tld
    );
    println!("  assigned_ipv4: {}", outcome.assigned_ipv4);
    println!("  bundle_serial: {}", outcome.signed_bundle.serial());
    println!("  device_key:    {}", paths.key_path.display());
    println!("  bundle_signed: {}", paths.bundle_path.display());
    println!("  node_toml:     {}", paths.node_toml_path.display());
    if let Some(dev) = dev_name {
        println!("  dev_name:      {dev}");
    }
    if let Some(acct) = system_account {
        println!(
            "  system_user:   {} (uid {}, gid {}, home {})",
            acct.username,
            acct.uid,
            acct.gid,
            acct.home_dir.display()
        );
    }
    println!();
    println!("Next steps:");
    if let Some(acct) = system_account {
        let unit = match multi {
            Some(name) => format!("irohnet@{name}"),
            None => "irohnet".to_owned(),
        };
        println!(
            "  1. Enable service:        sudo systemctl enable --now {unit}  (service user: {})",
            acct.username
        );
    } else {
        #[cfg(windows)]
        {
            println!("  1. Start background task: Start-ScheduledTask -TaskName irohnet");
            println!(
                "     Or foreground test:    irohnet.exe up --config {}",
                paths.node_toml_path.display()
            );
        }
        #[cfg(not(windows))]
        {
            println!(
                "  1. Start foreground test: sudo irohnet up --config {}",
                paths.node_toml_path.display()
            );
            #[cfg(target_os = "macos")]
            {
                println!(
                    "     Or start LaunchDaemon: sudo launchctl bootstrap system /Library/LaunchDaemons/com.irohnet.daemon.plist"
                );
                println!(
                    "     (If already loaded:    sudo launchctl kickstart -k system/com.irohnet.daemon)"
                );
            }
            #[cfg(target_os = "linux")]
            println!(
                "     Or for systemd:        rerun with --system irohnet, then sudo systemctl enable --now irohnet"
            );
        }
    }
    println!(
        "  2. Configure .{} DNS:     irohnet dns resolver-config --config {}",
        outcome.dns_tld,
        paths.node_toml_path.display()
    );
}
