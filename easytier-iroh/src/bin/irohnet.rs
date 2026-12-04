//! `irohnet` daemon and key inspection CLI (M2).
//!
//! - `irohnet init`: creates the `0600` device key and prints its endpoint ID.
//! - `irohnet info`: prints the endpoint ID (and node summary if given a config)
//!   without binding an iroh endpoint or taking the daemon lock (D11).
//! - `irohnet up --config <path>`: acquires the exclusive key lock, binds the
//!   single iroh endpoint, wires it into EasyTier via `NativeExternalTransport`,
//!   and runs until SIGINT/SIGTERM.

use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use easytier::instance::factory::NativeInstanceFactory;
use easytier_core::{instance::manager::InstanceFactory as _, process_runtime::CoreProcessRuntime};
use easytier_iroh::{
    build_external_transport,
    config::NodeConfig,
    endpoint::IrohEndpoint,
    endpoint_url,
    key_store::{init_key, load_or_create_and_lock, read_endpoint_id},
};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "irohnet", about = "Private mesh VPN over iroh (EasyTier fork)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a persistent 0600 device key (idempotent if already present)
    /// and print its iroh endpoint ID.
    Init {
        /// Path to the node.toml configuration file (uses its key_path).
        #[arg(long, conflicts_with = "key")]
        config: Option<PathBuf>,
        /// Direct path to the device key file.
        #[arg(long, conflicts_with = "config")]
        key: Option<PathBuf>,
    },
    /// Print this device's iroh endpoint ID and config summary without binding
    /// an endpoint.
    Info {
        /// Path to the node.toml configuration file.
        #[arg(long, conflicts_with = "key")]
        config: Option<PathBuf>,
        /// Direct path to the device key file.
        #[arg(long, conflicts_with = "config")]
        key: Option<PathBuf>,
    },
    /// Start the irohnet node daemon.
    Up {
        /// Path to the node.toml configuration file.
        #[arg(long, short = 'c')]
        config: PathBuf,
    },
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,easytier_iroh=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    match cli.command {
        Command::Init { config, key } => cmd_init(config, key),
        Command::Info { config, key } => cmd_info(config, key),
        Command::Up { config } => cmd_up(config).await,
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
        println!("hostname:     {}", cfg.hostname);
        println!("virtual_ipv4: {}", cfg.virtual_ipv4);
        println!("mtu:          {}", cfg.mtu);
        println!("key_path:     {}", cfg.key_path.display());
        if cfg.relay_urls.is_empty() {
            println!("relays:       disabled");
        } else {
            let list: Vec<String> = cfg.relay_urls.iter().map(ToString::to_string).collect();
            println!("relays:       {}", list.join(", "));
        }
        println!("relay_only:   {}", cfg.relay_only);
        println!("relay_v3:     {}", cfg.require_relay_v3);
        println!("peers:        {}", cfg.peers.len());
        return Ok(());
    }

    let key_path = resolve_key_path(None, key)?;
    let id = read_endpoint_id(&key_path)?;
    println!("endpoint_id: {id}");
    println!("listen_url:  {}", endpoint_url(id));
    Ok(())
}

async fn cmd_up(config_path: PathBuf) -> anyhow::Result<()> {
    let node_cfg = NodeConfig::from_file(&config_path)?;
    let device_key = load_or_create_and_lock(&node_cfg.key_path)?;
    let local_id = device_key.endpoint_id();

    tracing::info!(
        hostname = %node_cfg.hostname,
        endpoint_id = %local_id,
        virtual_ipv4 = %node_cfg.virtual_ipv4,
        mtu = node_cfg.mtu,
        relays = node_cfg.relay_urls.len(),
        peers = node_cfg.peers.len(),
        "starting irohnet"
    );

    let iroh = IrohEndpoint::bind(node_cfg.to_endpoint_config(device_key.secret_key().clone()))
        .await
        .context("failed to start iroh endpoint")?;

    if !node_cfg.relay_urls.is_empty() {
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

    let et_config = node_cfg.to_easytier_config(local_id);
    let transport = build_external_transport(&iroh);
    let instance = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(transport)
        .create(et_config, ())
        .context("failed to create EasyTier instance")?;

    instance
        .start()
        .await
        .context("failed to start EasyTier instance")?;

    tracing::info!(
        listen = %endpoint_url(local_id),
        "irohnet running; press Ctrl-C to stop"
    );

    wait_for_shutdown_signal().await?;
    tracing::info!("shutdown signal received, stopping irohnet...");

    instance.stop().await;
    iroh.close().await;
    drop(device_key);
    Ok(())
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
