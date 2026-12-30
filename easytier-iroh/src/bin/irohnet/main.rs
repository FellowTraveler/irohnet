//! `irohnet` daemon, key inspection, and signed-bundle CLI.

mod bundle_cli;
mod dns_cli;
mod invite_cmd;
mod invite_enroll;
mod invite_ui;
mod join_cmd;
mod log_rotator;
mod passphrase;
mod status_cli;
mod system_install;
mod up_cmd;
mod up_status;

use std::path::PathBuf;

use anyhow::bail;
use clap::{Parser, Subcommand};
use easytier_iroh::{
    SCHEME,
    bundle::BundleStore,
    config::NodeConfig,
    key_store::{init_key, read_endpoint_id},
    mdns::MdnsMode,
};
use tracing_subscriber::EnvFilter;

use crate::{
    bundle_cli::{BundleCommand, run_bundle_command},
    dns_cli::{DnsCommand, run_dns_command},
    invite_cmd::{InviteArgs, cmd_invite},
    join_cmd::{JoinArgs, cmd_join},
    log_rotator::{DEFAULT_LOG_KEEP, DEFAULT_LOG_MAX_BYTES, RotatingFileWriter},
    status_cli::cmd_status,
    up_cmd::cmd_up,
};

#[derive(Parser, Debug)]
#[command(
    name = "irohnet",
    version,
    about = "Private mesh VPN over iroh (EasyTier fork)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a persistent 0600 device key (idempotent if already present)
    /// and print its iroh endpoint ID.
    Init {
        #[arg(long, conflicts_with = "key")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        key: Option<PathBuf>,
    },
    /// Print this device's iroh endpoint ID and config/bundle summary without
    /// binding an endpoint.
    Info {
        #[arg(long, conflicts_with = "key")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "config")]
        key: Option<PathBuf>,
    },
    /// Start the irohnet node daemon.
    Up {
        #[arg(long, short = 'c')]
        config: PathBuf,
        /// Optional rotating log file path (in-process rotation avoids unlinked-inode leaks).
        #[arg(long)]
        log_file: Option<PathBuf>,
        /// Maximum log file size in bytes before rotation (used with --log-file).
        #[arg(long, default_value_t = DEFAULT_LOG_MAX_BYTES)]
        log_max_bytes: u64,
        /// Number of rotated log files to retain (used with --log-file).
        #[arg(long, default_value_t = DEFAULT_LOG_KEEP)]
        log_keep: usize,
    },
    /// Offline admin keygen, signing, verification, and inspection for signed bundles.
    Bundle {
        #[command(subcommand)]
        action: BundleCommand,
    },
    /// Mesh DNS helper commands (macOS /etc/resolver/<tld> configuration).
    Dns {
        #[command(subcommand)]
        action: DnsCommand,
    },
    /// Query live status from a running irohnet daemon without binding the device key.
    Status {
        /// Optional node.toml to read status_socket_path from.
        #[arg(long, short = 'c', conflicts_with = "socket")]
        config: Option<PathBuf>,
        /// Direct path to the daemon's Unix status socket (default: /var/run/irohnet.sock).
        #[arg(long, conflicts_with = "config")]
        socket: Option<PathBuf>,
        /// Emit raw JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Generate a one-time invite link + QR code to enroll a new device into the mesh.
    Invite(Box<InviteArgs>),
    /// Join a mesh using a one-time `irohnet://invite/...` link (writes key, bundle, node.toml).
    Join(Box<JoinArgs>),
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,easytier_iroh=info"));

    if let Command::Up {
        ref log_file,
        log_max_bytes,
        log_keep,
        ..
    } = cli.command
        && let Some(path) = log_file
    {
        let writer = RotatingFileWriter::open(path.clone(), log_max_bytes, log_keep)?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(writer)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    match cli.command {
        Command::Init { config, key } => cmd_init(config, key),
        Command::Info { config, key } => cmd_info(config, key),
        Command::Up { config, .. } => cmd_up(config).await,
        Command::Bundle { action } => run_bundle_command(action),
        Command::Dns { action } => run_dns_command(action),
        Command::Status {
            config,
            socket,
            json,
        } => cmd_status(config, socket, json).await,
        Command::Invite(args) => cmd_invite(*args).await,
        Command::Join(args) => cmd_join(*args).await,
    }
}

fn cmd_init(config: Option<PathBuf>, key: Option<PathBuf>) -> anyhow::Result<()> {
    let key_path = resolve_key_path(config.as_deref(), key)?;
    let id = init_key(&key_path)?;
    println!("endpoint_id: {id}");
    println!("listen_url:  {SCHEME}://{id}");
    println!("key_path:    {}", key_path.display());
    Ok(())
}

fn cmd_info(config: Option<PathBuf>, key: Option<PathBuf>) -> anyhow::Result<()> {
    if let Some(cfg_path) = config {
        let cfg = NodeConfig::from_file(&cfg_path)?;
        let id = read_endpoint_id(&cfg.key_path)?;
        println!("endpoint_id:  {id}");
        println!("listen_url:   {SCHEME}://{id}");
        println!("key_path:     {}", cfg.key_path.display());
        println!("mtu:          {}", cfg.mtu);
        println!("relay_only:   {}", cfg.relay_only);
        println!("relay_v3:     {}", cfg.require_relay_v3);
        if cfg.relay_auth_token.is_some() {
            println!("relay_auth:   configured");
        }
        let effective_mdns = if cfg.relay_only {
            MdnsMode::Off
        } else {
            cfg.mdns
        };
        println!("mdns:         {effective_mdns}");
        if cfg.is_bundle_mode() {
            let admin_pubkey = cfg
                .admin_pubkey
                .ok_or_else(|| anyhow::anyhow!("admin_pubkey missing in bundle mode"))?;
            let bundle_path = cfg
                .bundle_path
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("bundle_path missing in bundle mode"))?;
            let bundle =
                BundleStore::inspect(admin_pubkey, bundle_path, cfg.serial_state_path.as_deref())?;
            let resolved = cfg.resolve_with_bundle(id, &bundle)?;
            match cfg.dns_listen_addr {
                Some(addr) => println!("mesh_dns:     {} (*.{})", addr, resolved.dns_tld),
                None => println!("mesh_dns:     disabled"),
            }
            println!("mode:         signed-bundle (serial {})", bundle.serial());
            println!("hostname:     {}", resolved.hostname);
            println!("virtual_ipv4: {}", resolved.virtual_ipv4);
            print_relays(&resolved.relay_urls);
            println!(
                "peers:        {} ({} policy-permitted, {} initial-dial, lazy={})",
                resolved.peers.len(),
                resolved.policy_peers.len(),
                resolved.dial_peers.len(),
                resolved.lazy_active,
            );
            println!("policy_rules: {}", bundle.payload().policy.rules.len());
            if !resolved.advertise_routes.is_empty() {
                println!("adv_routes:   {:?}", resolved.advertise_routes);
            }
            if !resolved.peer_routes.is_empty() {
                println!("peer_routes:  {:?}", resolved.peer_routes);
            }
            println!("exit_node:    {}", resolved.enable_exit_node);
            if let Some(exit_ip) = resolved.exit_node_ip {
                println!("using_exit:   {exit_ip}");
            }
            if !cfg.extra_key_paths.is_empty() {
                println!("extra_keys:   {}", cfg.extra_key_paths.len());
                for extra_path in &cfg.extra_key_paths {
                    let extra_id = read_endpoint_id(extra_path)?;
                    if let Some(dev) = bundle.payload().device_by_id(&extra_id) {
                        println!(
                            "  - {} ({}, {}/{})",
                            dev.name,
                            extra_id,
                            dev.ipv4,
                            bundle.payload().subnet.network_length()
                        );
                    } else {
                        println!("  - {} (not enrolled in bundle)", extra_id);
                    }
                }
            }
        } else {
            match cfg.dns_listen_addr {
                Some(addr) => {
                    println!("mesh_dns:     {} (*.{})", addr, cfg.effective_dns_tld(None))
                }
                None => println!("mesh_dns:     disabled"),
            }
            let virtual_ipv4 = cfg.virtual_ipv4.ok_or_else(|| {
                anyhow::anyhow!("virtual_ipv4 missing in validated static config")
            })?;
            println!("mode:         static (no signed bundle/guard)");
            println!("hostname:     {}", cfg.hostname);
            println!("virtual_ipv4: {virtual_ipv4}");
            print_relays(&cfg.relay_urls);
            println!("peers:        {}", cfg.peers.len());
        }
        return Ok(());
    }

    let key_path = resolve_key_path(None, key)?;
    let id = read_endpoint_id(&key_path)?;
    println!("endpoint_id: {id}");
    println!("listen_url:  {SCHEME}://{id}");
    Ok(())
}

fn print_relays(relays: &[iroh::RelayUrl]) {
    if relays.is_empty() {
        println!("relays:       disabled");
    } else {
        let list: Vec<String> = relays.iter().map(ToString::to_string).collect();
        println!("relays:       {}", list.join(", "));
    }
}

fn resolve_key_path(
    config_path: Option<&std::path::Path>,
    key_path: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    if let Some(path) = key_path {
        return Ok(path);
    }
    if let Some(cfg_path) = config_path {
        return Ok(NodeConfig::from_file(cfg_path)?.key_path);
    }
    bail!("either --config <node.toml> or --key <key-file> must be specified")
}
