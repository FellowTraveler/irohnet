//! `irohnet invite` command: live single-use or batch invite link & QR code enrollment.

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context as _, bail, ensure};
use clap::Args;
use easytier_iroh::{
    dns::{DEFAULT_DNS_TLD, validate_dns_tld},
    endpoint::validate_relay_auth_token,
    invite::{
        DEFAULT_INVITE_TTL_SECS, DEFAULT_PSK_INVITE_TTL_SECS, InviteServer, InviteServerConfig,
        MIN_INVITE_PSK_BYTES, next_available_ipv4, parse_timeout_secs,
        validate_explicit_device_name,
    },
    key_store::{is_encrypted_key_file, read_endpoint_id},
};
use iroh::RelayUrl;
use zeroize::Zeroizing;

use crate::{
    invite_enroll::{EnrollContext, approve_joiner, commit_enrolled_device, release_enroll_lock},
    invite_ui::{
        BundleSourceKind, default_admin_dir, load_bundle_source, preflight_tags,
        print_invite_banner, read_secret_arg, validate_requested_ip, warn_if_unwritable,
    },
    passphrase::load_admin_key_interactive,
};

#[derive(Args)]
pub struct InviteArgs {
    /// Path to the offline 0600 admin secret key (default: ~/.config/irohnet-admin/admin.key).
    #[arg(long)]
    pub admin_key: Option<PathBuf>,

    /// Passphrase file for unlocking an encrypted admin_key (or IROHNET_ADMIN_KEY_PASSPHRASE / prompt).
    #[arg(long)]
    pub passphrase_file: Option<PathBuf>,

    /// Path to unsigned bundle.toml OR an already-signed bundle file (updated in-place when signed).
    #[arg(long, alias = "bundle")]
    pub bundle_toml: Option<PathBuf>,

    /// Output path for the newly signed bundle (default: in-place for signed input, or sibling bundle.signed).
    #[arg(long)]
    pub bundle_out: Option<PathBuf>,

    /// Optional extra path to also copy the signed bundle to (e.g. /var/lib/irohnet/bundle.signed)
    /// so a running local daemon reloads and gossips it immediately.
    #[arg(long)]
    pub push_bundle: Option<PathBuf>,

    /// Pre-assign a specific device name (single-use invites only).
    #[arg(long)]
    pub name: Option<String>,

    /// Pre-assign a specific IPv4 inside the mesh subnet (single-use invites only).
    #[arg(long)]
    pub ip: Option<Ipv4Addr>,

    /// Policy tags to assign to enrolled device(s) (repeatable, e.g. --tag servers).
    #[arg(long = "tag")]
    pub tags: Vec<String>,

    /// Override DNS TLD for joining devices (default: network_name from bundle, else "mesh").
    #[arg(long)]
    pub dns_tld: Option<String>,

    /// Invite timeout (e.g. 10m, 2h, 24h, or seconds). Defaults to 24h with --psk, 10m otherwise.
    #[arg(long, alias = "ttl")]
    pub timeout: Option<String>,

    /// Maximum devices this invite may enroll (1 = single-use, N = batch of N, 0 = unlimited until timeout).
    #[arg(long, alias = "count", default_value_t = 1)]
    pub max_uses: usize,

    /// Out-of-band pre-shared key for auto-approval (never included in URI/QR; or set IROHNET_INVITE_PSK).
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

    /// Override relay URLs for this invite session (default: relay_urls from bundle).
    #[arg(long = "relay")]
    pub relays: Vec<RelayUrl>,

    /// Optional relay bearer token (or set IROHNET_RELAY_AUTH_TOKEN) embedded in the invite.
    #[arg(
        long,
        env = "IROHNET_RELAY_AUTH_TOKEN",
        hide_env_values = true,
        conflicts_with = "relay_auth_token_file"
    )]
    pub relay_auth_token: Option<String>,

    /// Path to a file containing the relay bearer token (avoids exposing it in CLI argv).
    #[arg(long, conflicts_with = "relay_auth_token")]
    pub relay_auth_token_file: Option<PathBuf>,

    /// Optional direct socket address hint(s) (useful for relay-less LAN invites).
    #[arg(long = "direct-addr")]
    pub direct_addrs: Vec<SocketAddr>,

    /// Suppress terminal QR code output and print only the invite link.
    #[arg(long)]
    pub no_qr: bool,

    /// Invert QR code foreground/background (use on dark-background terminals).
    #[arg(long)]
    pub invert_qr: bool,

    /// Approve joining device(s) automatically without prompting [y/N] (prefer --psk for unattended use).
    #[arg(long)]
    pub auto_approve: bool,
}

impl fmt::Debug for InviteArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteArgs")
            .field("bundle_toml", &self.bundle_toml)
            .field("name", &self.name)
            .field("tags", &self.tags)
            .field("timeout", &self.timeout)
            .field("max_uses", &self.max_uses)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

pub async fn cmd_invite(args: InviteArgs) -> anyhow::Result<()> {
    let admin_dir = default_admin_dir();
    let admin_key_path = args
        .admin_key
        .clone()
        .unwrap_or_else(|| admin_dir.join("admin.key"));
    let bundle_path = args
        .bundle_toml
        .clone()
        .unwrap_or_else(|| admin_dir.join("bundle.toml"));

    let psk = read_secret_arg(args.psk.as_deref(), args.psk_file.as_deref(), "invite PSK")?;
    if let Some(ref secret) = psk {
        ensure!(
            secret.len() >= MIN_INVITE_PSK_BYTES,
            "invite PSK must be at least {MIN_INVITE_PSK_BYTES} bytes long"
        );
    }
    if args.auto_approve && psk.is_none() {
        ensure!(
            args.max_uses != 0,
            "--auto-approve with --max-uses 0 (unlimited) requires --psk / --psk-file"
        );
        eprintln!(
            "warning: --auto-approve without --psk trusts anyone possessing the invite URI; prefer --psk for unattended enrollment."
        );
    }
    let relay_auth_token = read_secret_arg(
        args.relay_auth_token.as_deref(),
        args.relay_auth_token_file.as_deref(),
        "relay auth token",
    )?;
    if let Some(ref tok) = relay_auth_token {
        validate_relay_auth_token(tok)?;
    }

    let timeout_secs = match args.timeout.as_deref() {
        Some(raw) => parse_timeout_secs(raw)?,
        None if psk.is_some() => DEFAULT_PSK_INVITE_TTL_SECS,
        None => DEFAULT_INVITE_TTL_SECS,
    };
    if args.max_uses != 1 {
        ensure!(
            args.name.is_none() && args.ip.is_none(),
            "--name and --ip cannot be combined with batch invites (--max-uses != 1)"
        );
    }
    preflight_tags(&args.tags)?;

    let admin_pubkey = read_endpoint_id(&admin_key_path).with_context(|| {
        format!(
            "failed to read admin key at {} (pass --admin-key to specify a path)",
            admin_key_path.display()
        )
    })?;
    // Unlock encrypted admin keys once up front so bad passphrases fail before
    // printing the invite URI and batch sessions never re-prompt mid-enrollment.
    let unlocked_admin_seed = if is_encrypted_key_file(&admin_key_path)? {
        let key = load_admin_key_interactive(&admin_key_path, args.passphrase_file.as_deref())?;
        ensure!(
            key.endpoint_id() == admin_pubkey,
            "unlocked admin key public key mismatch"
        );
        Some(Arc::new(Zeroizing::new(key.secret_key().to_bytes())))
    } else {
        None
    };
    let (source_kind, initial_payload) = load_bundle_source(&bundle_path, admin_pubkey)?;

    let bundle_out_path = match (&args.bundle_out, source_kind) {
        (Some(explicit), _) => explicit.clone(),
        (None, BundleSourceKind::Signed) => bundle_path.clone(),
        (None, BundleSourceKind::UnsignedToml) => bundle_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("bundle.signed"),
    };
    let in_place_signed = source_kind == BundleSourceKind::Signed && bundle_out_path == bundle_path;

    let dns_tld = match &args.dns_tld {
        Some(explicit) => {
            validate_dns_tld(explicit)?;
            explicit.clone()
        }
        None => {
            let candidate = initial_payload.network_name.trim().to_ascii_lowercase();
            if validate_dns_tld(&candidate).is_ok() {
                candidate
            } else {
                DEFAULT_DNS_TLD.to_owned()
            }
        }
    };

    let suggested_name = match &args.name {
        Some(raw) => {
            let clean = validate_explicit_device_name(raw)?;
            ensure!(
                !initial_payload.devices.iter().any(|d| d.name == clean),
                "--name {clean:?} is already assigned in {}",
                bundle_path.display()
            );
            if let Some(zone) = initial_payload.delegated_zone_for_device(&clean) {
                bail!("--name {clean:?} cannot be registered inside delegated DNS zone {zone:?}");
            }
            Some(clean)
        }
        None => None,
    };

    if let Some(ip) = args.ip {
        validate_requested_ip(&initial_payload, ip, &bundle_path)?;
    } else {
        let _ = next_available_ipv4(&initial_payload)?;
    }
    if in_place_signed {
        warn_if_unwritable(&bundle_out_path, "signed bundle");
    }
    if let Some(ref push_path) = args.push_bundle {
        warn_if_unwritable(push_path, "--push-bundle");
    }

    let relay_urls = if args.relays.is_empty() {
        initial_payload.relay_urls.clone()
    } else {
        args.relays.clone()
    };

    let has_psk = psk.is_some();
    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey,
        network_name: initial_payload.network_name.clone(),
        suggested_name: suggested_name.clone(),
        relay_urls,
        relay_auth_token,
        psk,
        direct_addrs: args.direct_addrs.clone(),
        bind_addr: None,
        ttl: Duration::from_secs(timeout_secs),
    })
    .await?;

    print_invite_banner(
        &server,
        &initial_payload.network_name,
        admin_pubkey,
        suggested_name.as_deref(),
        timeout_secs,
        args.max_uses,
        has_psk,
        &args,
    )?;

    let ctx = EnrollContext {
        admin_key_path,
        admin_pubkey,
        unlocked_admin_seed,
        bundle_path,
        bundle_out_path,
        push_bundle: args.push_bundle,
        source_kind,
        in_place_signed,
        auto_approve: args.auto_approve,
        fixed_name: suggested_name,
        fixed_ip: args.ip,
        tags: args.tags,
        dns_tld,
        pending_toml: Arc::new(Mutex::new(None)),
        latest_payload: Arc::new(Mutex::new(initial_payload)),
        active_lock: Arc::new(Mutex::new(None)),
    };

    let max_uses_opt = (args.max_uses > 0).then_some(args.max_uses);
    let approve_ctx = ctx.clone();
    let commit_ctx = ctx.clone();
    let finalize_ctx = ctx.clone();
    let enrolled = tokio::select! {
        res = server.accept_many_with_finalize(
            max_uses_opt,
            move |pending| {
                let c = approve_ctx.clone();
                async move { approve_joiner(&c, pending).await }
            },
            move |device| {
                let c = commit_ctx.clone();
                let dev = device.clone();
                async move { commit_enrolled_device(&c, &dev) }
            },
            move || release_enroll_lock(&finalize_ctx),
        ) => res?,
        _ = tokio::signal::ctrl_c() => {
            bail!("invite cancelled by user");
        }
    };

    println!();
    println!(
        "Invite session complete ({} device(s) enrolled).",
        enrolled.len()
    );
    Ok(())
}
