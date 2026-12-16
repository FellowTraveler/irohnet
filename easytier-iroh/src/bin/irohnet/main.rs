//! `irohnet` daemon, key inspection, and signed-bundle CLI.

mod bundle_cli;
mod dns_cli;
mod invite_cmd;
mod join_cmd;
mod log_rotator;
mod status_cli;

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use easytier::instance::factory::NativeInstanceFactory;
use easytier_core::{instance::manager::InstanceFactory as _, process_runtime::CoreProcessRuntime};
use easytier_iroh::{
    build_external_transport, build_guarded_external_transport,
    bundle::BundleStore,
    bundle_sync::BundleRuntime,
    config::NodeConfig,
    dns::{DnsCatalog, DnsCatalogHandle, MeshDnsServer},
    endpoint::IrohEndpoint,
    endpoint_url,
    guard::MeshGuard,
    key_store::{init_key, load_or_create_and_lock, read_endpoint_id},
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
    status::{GuardStatsSnapshot, PeerStatusEntry, StatusServer, StatusSnapshot},
};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::{
    bundle_cli::{BundleCommand, run_bundle_command},
    dns_cli::{DnsCommand, run_dns_command},
    invite_cmd::{InviteArgs, cmd_invite},
    join_cmd::{JoinArgs, cmd_join},
    log_rotator::{DEFAULT_LOG_KEEP, DEFAULT_LOG_MAX_BYTES, RotatingFileWriter},
    status_cli::cmd_status,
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
    Invite(InviteArgs),
    /// Join a mesh using a one-time `irohnet://invite/...` link (writes key, bundle, node.toml).
    Join(JoinArgs),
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
        Command::Invite(args) => cmd_invite(args).await,
        Command::Join(args) => cmd_join(args).await,
    }
}

fn cmd_init(config: Option<PathBuf>, key: Option<PathBuf>) -> anyhow::Result<()> {
    let key_path = resolve_key_path(config.as_deref(), key)?;
    let id = init_key(&key_path)?;
    println!("endpoint_id: {id}");
    println!("listen_url:  {}", endpoint_url(id));
    println!("key_path:    {}", key_path.display());
    Ok(())
}

fn cmd_info(config: Option<PathBuf>, key: Option<PathBuf>) -> anyhow::Result<()> {
    if let Some(cfg_path) = config {
        let cfg = NodeConfig::from_file(&cfg_path)?;
        let id = read_endpoint_id(&cfg.key_path)?;
        println!("endpoint_id:  {id}");
        println!("listen_url:   {}", endpoint_url(id));
        println!("key_path:     {}", cfg.key_path.display());
        println!("mtu:          {}", cfg.mtu);
        println!("relay_only:   {}", cfg.relay_only);
        println!("relay_v3:     {}", cfg.require_relay_v3);
        match cfg.dns_listen_addr {
            Some(addr) => println!("mesh_dns:     {} (*.{})", addr, cfg.dns_tld),
            None => println!("mesh_dns:     disabled"),
        }

        if cfg.is_bundle_mode() {
            let bundle = BundleStore::inspect(
                cfg.admin_pubkey.expect("bundle mode"),
                cfg.bundle_path.as_deref().expect("bundle mode"),
                cfg.serial_state_path.as_deref(),
            )?;
            let resolved = cfg.resolve_with_bundle(id, &bundle)?;
            println!("mode:         signed-bundle (serial {})", bundle.serial());
            println!("hostname:     {}", resolved.hostname);
            println!("virtual_ipv4: {}", resolved.virtual_ipv4);
            print_relays(&resolved.relay_urls);
            println!("peers:        {}", resolved.peers.len());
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
        } else {
            println!("mode:         static (no signed bundle/guard)");
            println!("hostname:     {}", cfg.hostname);
            println!(
                "virtual_ipv4: {}",
                cfg.virtual_ipv4.expect("validated static config")
            );
            print_relays(&cfg.relay_urls);
            println!("peers:        {}", cfg.peers.len());
        }
        return Ok(());
    }

    let key_path = resolve_key_path(None, key)?;
    let id = read_endpoint_id(&key_path)?;
    println!("endpoint_id: {id}");
    println!("listen_url:  {}", endpoint_url(id));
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

async fn cmd_up(config_path: PathBuf) -> anyhow::Result<()> {
    let node_cfg = NodeConfig::from_file(&config_path)?;
    let device_key = load_or_create_and_lock(&node_cfg.key_path)?;
    let local_id = device_key.endpoint_id();

    let started_at = Instant::now();
    let bg_cancel = CancellationToken::new();
    let (iroh, et_config, transport, has_relays, bundle_ctx) = if node_cfg.is_bundle_mode() {
        let store = Arc::new(BundleStore::load(
            node_cfg.admin_pubkey.expect("bundle mode"),
            node_cfg.bundle_path.clone().expect("bundle mode"),
            node_cfg.serial_state_path.clone(),
        )?);
        let initial_bundle = store.current();
        let resolved = node_cfg.resolve_with_bundle(local_id, &initial_bundle)?;
        let compiled = Arc::new(CompiledPolicy::compile(initial_bundle.payload())?);
        let guard = Arc::new(MeshGuard::new(local_id, compiled));
        let dns_catalog = if let Some(dns_addr) = node_cfg.dns_listen_addr {
            let catalog = DnsCatalogHandle::new(DnsCatalog::from_bundle(initial_bundle.payload()));
            let dns_server =
                MeshDnsServer::bind(dns_addr, node_cfg.dns_tld.clone(), catalog.clone()).await?;
            tracing::info!(
                listen = %dns_server.local_addr(),
                tld = %dns_server.tld(),
                entries = catalog.load().len(),
                "starting authoritative mesh DNS responder"
            );
            dns_server.spawn(bg_cancel.clone());
            Some(catalog)
        } else {
            None
        };

        tracing::info!(
            hostname = %resolved.hostname,
            endpoint_id = %local_id,
            virtual_ipv4 = %resolved.virtual_ipv4,
            mtu = node_cfg.mtu,
            bundle_serial = initial_bundle.serial(),
            relays = resolved.relay_urls.len(),
            peers = resolved.peers.len(),
            policy_rules = initial_bundle.payload().policy.rules.len(),
            "starting irohnet (signed-bundle + mesh guard)"
        );

        let ep_cfg = node_cfg.to_bundle_endpoint_config(device_key.secret_key().clone(), &resolved);
        let has_relays = !resolved.relay_urls.is_empty();
        let iroh = IrohEndpoint::bind(ep_cfg)
            .await
            .context("failed to start iroh endpoint")?;
        let registry = Arc::new(ConnectionRegistry::with_allowlist(iroh.allowlist().clone()));
        let runtime =
            BundleRuntime::with_dns(local_id, iroh.clone(), store, guard, registry, dns_catalog);
        runtime.spawn_background_tasks(bg_cancel.clone());

        let transport = build_guarded_external_transport(&iroh, runtime.clone());
        let et_config = node_cfg.to_bundle_easytier_config(local_id, &resolved);
        (
            iroh,
            et_config,
            transport,
            has_relays,
            Some((runtime, resolved)),
        )
    } else {
        let virtual_ipv4 = node_cfg
            .virtual_ipv4
            .ok_or_else(|| anyhow::anyhow!("virtual_ipv4 missing in validated static config"))?;
        if let Some(dns_addr) = node_cfg.dns_listen_addr {
            let catalog = DnsCatalogHandle::new(DnsCatalog::from_entries([(
                node_cfg.hostname.clone(),
                virtual_ipv4.address(),
            )]));
            let dns_server =
                MeshDnsServer::bind(dns_addr, node_cfg.dns_tld.clone(), catalog).await?;
            tracing::info!(
                listen = %dns_server.local_addr(),
                tld = %dns_server.tld(),
                "starting static-mode mesh DNS responder"
            );
            dns_server.spawn(bg_cancel.clone());
        }
        tracing::info!(
            hostname = %node_cfg.hostname,
            endpoint_id = %local_id,
            virtual_ipv4 = %virtual_ipv4,
            mtu = node_cfg.mtu,
            relays = node_cfg.relay_urls.len(),
            peers = node_cfg.peers.len(),
            "starting irohnet (static config; no signed bundle/guard)"
        );
        let has_relays = !node_cfg.relay_urls.is_empty();
        let iroh = IrohEndpoint::bind(node_cfg.to_endpoint_config(device_key.secret_key().clone()))
            .await
            .context("failed to start iroh endpoint")?;
        let transport = build_external_transport(&iroh);
        let et_config = node_cfg.to_easytier_config(local_id);
        (iroh, et_config, transport, has_relays, None)
    };

    if has_relays {
        tracing::info!("waiting for iroh relay connection...");
        match tokio::time::timeout(std::time::Duration::from_secs(10), iroh.endpoint().online())
            .await
        {
            Ok(()) => tracing::info!("iroh endpoint online"),
            Err(_) => {
                tracing::warn!("timed out waiting for initial relay connection; continuing");
            }
        }
    }

    let instance = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(transport)
        .create(et_config, ())
        .context("failed to create EasyTier instance")?;

    instance
        .start()
        .await
        .context("failed to start EasyTier instance")?;

    // Bind status socket AFTER instance.start() succeeds so startup errors
    // never leave a stale socket on disk. Works in both signed-bundle and static modes.
    let status_handle = if let Some(ref sock_path) = node_cfg.status_socket_path {
        let cfg_snap = node_cfg.clone();
        let provider: easytier_iroh::status::StatusProvider =
            if let Some((ref rt_ref, ref initial_res)) = bundle_ctx {
                let rt = rt_ref.clone();
                let res_snap = initial_res.clone();
                Arc::new(move || {
                    let bundle = rt.store().current();
                    let payload = bundle.payload();
                    let live: HashMap<_, _> =
                        rt.registry().live_connections().into_iter().collect();
                    let local_dev = payload.device_by_id(&local_id);
                    let hostname = local_dev
                        .map(|d| d.name.clone())
                        .unwrap_or_else(|| format!("{} (revoked)", res_snap.hostname));
                    let virtual_ipv4 = local_dev
                        .map(|d| format!("{}/{}", d.ipv4, payload.subnet.network_length()))
                        .unwrap_or_else(|| res_snap.virtual_ipv4.to_string());
                    let advertise_routes = local_dev
                        .map(|d| d.advertise_routes.iter().map(ToString::to_string).collect())
                        .unwrap_or_default();
                    let peer_routes = if cfg_snap.accept_routes {
                        payload
                            .devices
                            .iter()
                            .filter(|d| d.endpoint_id != local_id)
                            .flat_map(|d| d.advertise_routes.iter().map(ToString::to_string))
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let exit_node = local_dev.is_some_and(|d| d.exit_node);
                    let peers = payload
                        .devices
                        .iter()
                        .filter(|d| d.endpoint_id != local_id)
                        .map(|d| match live.get(&d.endpoint_id) {
                            Some(conn) => PeerStatusEntry::from_connection(
                                Some(d.name.clone()),
                                Some(d.ipv4.to_string()),
                                conn,
                            ),
                            None => PeerStatusEntry {
                                name: Some(d.name.clone()),
                                endpoint_id: d.endpoint_id.to_string(),
                                ipv4: Some(d.ipv4.to_string()),
                                connected: false,
                                path: "disconnected".to_owned(),
                                remote_addr: None,
                                max_datagram: None,
                            },
                        })
                        .collect();
                    StatusSnapshot {
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        mode: "signed-bundle".to_owned(),
                        hostname,
                        endpoint_id: local_id.to_string(),
                        virtual_ipv4,
                        uptime_secs: started_at.elapsed().as_secs(),
                        bundle_serial: Some(bundle.serial()),
                        policy_rules: payload.policy.rules.len(),
                        dns_listen: cfg_snap.dns_listen_addr.map(|a| a.to_string()),
                        dns_tld: cfg_snap.dns_tld.clone(),
                        advertise_routes,
                        peer_routes,
                        exit_node,
                        using_exit_node: res_snap.exit_node_ip.map(|ip| ip.to_string()),
                        guard: Some(GuardStatsSnapshot::capture(rt.guard().stats())),
                        peers,
                    }
                })
            } else {
                let vip_str = cfg_snap
                    .virtual_ipv4
                    .map(|v| v.to_string())
                    .unwrap_or_default();
                Arc::new(move || StatusSnapshot {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    mode: "static".to_owned(),
                    hostname: cfg_snap.hostname.clone(),
                    endpoint_id: local_id.to_string(),
                    virtual_ipv4: vip_str.clone(),
                    uptime_secs: started_at.elapsed().as_secs(),
                    bundle_serial: None,
                    policy_rules: 0,
                    dns_listen: cfg_snap.dns_listen_addr.map(|a| a.to_string()),
                    dns_tld: cfg_snap.dns_tld.clone(),
                    advertise_routes: Vec::new(),
                    peer_routes: Vec::new(),
                    exit_node: false,
                    using_exit_node: None,
                    guard: None,
                    peers: Vec::new(),
                })
            };
        let server = StatusServer::bind(sock_path.clone(), provider)?;
        tracing::info!(socket = %server.socket_path().display(), "status IPC socket ready");
        Some(server.spawn(bg_cancel.clone()))
    } else {
        None
    };

    if let Some((ref runtime, _)) = bundle_ctx {
        runtime.spawn_gossip_to_peers();
    }

    tracing::info!(
        listen = %endpoint_url(local_id),
        "irohnet running; press Ctrl-C to stop"
    );

    const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let endpoint_closed = iroh.endpoint().closed();
    tokio::select! {
        res = wait_for_shutdown_signal() => {
            res?;
            tracing::info!("shutdown signal received, stopping irohnet...");
            bg_cancel.cancel();
            if let Some(handle) = status_handle {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
            }
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, instance.stop()).await;
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, iroh.close()).await;
            drop(device_key);
            Ok(())
        }
        _ = endpoint_closed => {
            tracing::error!("iroh QUIC endpoint closed unexpectedly; exiting so supervisor can restart");
            bg_cancel.cancel();
            if let Some(handle) = status_handle {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
            }
            let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, instance.stop()).await;
            drop(device_key);
            bail!("iroh QUIC endpoint closed unexpectedly");
        }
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

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
