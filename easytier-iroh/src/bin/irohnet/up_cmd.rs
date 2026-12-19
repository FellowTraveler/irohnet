//! `irohnet up` daemon startup (single- and multi-identity) and graceful shutdown.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

use anyhow::{Context as _, bail, ensure};
use easytier::instance::factory::{NativeCoreInstance, NativeInstanceFactory};
use easytier_core::process_runtime::CoreProcessRuntime;
use easytier_iroh::{
    SCHEME, build_external_transport, build_guarded_external_transport,
    bundle::BundleStore,
    bundle_sync::{BundleRuntime, attach_instance_dial_sync},
    config::NodeConfig,
    dns::{DnsCatalog, DnsCatalogHandle},
    endpoint::IrohEndpoint,
    guard::MeshGuard,
    key_store::{DeviceKey, load_or_create_and_lock},
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
    status::StatusServer,
};
use futures::future::select_all;
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

use crate::up_status::{
    HostedBundleIdentity, bind_mesh_dns, build_bundle_status_provider,
    build_static_status_provider, wait_for_shutdown_signal,
};

struct RunningIdentity {
    local_id: EndpointId,
    device_key: DeviceKey,
    iroh: IrohEndpoint,
    instance: Arc<NativeCoreInstance>,
}

pub async fn cmd_up(config_path: PathBuf) -> anyhow::Result<()> {
    let node_cfg = NodeConfig::from_file(&config_path)?;
    let started_at = Instant::now();
    let bg_cancel = CancellationToken::new();

    let mut factory = NativeInstanceFactory::new(CoreProcessRuntime::new());
    if !node_cfg.extra_key_paths.is_empty() {
        factory = factory.with_shared_subnet_tun();
    }

    let (
        identities,
        has_relays,
        dns_allowed_ip,
        effective_dns_tld,
        dns_catalog,
        status_provider,
        runtimes,
    ) = if node_cfg.is_bundle_mode() {
        start_bundle_mode(&node_cfg, &factory, started_at, &bg_cancel).await?
    } else {
        start_static_mode(&node_cfg, &factory, started_at).await?
    };

    if has_relays {
        tracing::info!("waiting for iroh relay connection(s)...");
        for id in &identities {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                id.iroh.endpoint().online(),
            )
            .await
            {
                Ok(()) => tracing::info!(endpoint_id = %id.local_id, "iroh endpoint online"),
                Err(_) => {
                    tracing::warn!(
                        endpoint_id = %id.local_id,
                        "timed out waiting for initial relay connection; continuing"
                    );
                }
            }
        }
    }

    for id in &identities {
        id.instance
            .start()
            .await
            .with_context(|| format!("failed to start EasyTier instance for {}", id.local_id))?;
    }

    // Bind mesh DNS AFTER instance.start() so binding a local TUN IPv4 succeeds
    // once the TUN interface address is assigned.
    if let (Some(dns_addr), Some(catalog)) = (node_cfg.dns_listen_addr, dns_catalog) {
        let dns_server =
            bind_mesh_dns(dns_addr, dns_allowed_ip, effective_dns_tld, catalog.clone()).await?;
        tracing::info!(
            listen = %dns_server.local_addr(),
            tld = %dns_server.tld(),
            entries = catalog.load().len(),
            "starting authoritative mesh DNS responder"
        );
        dns_server.spawn(bg_cancel.clone());
    }

    let status_handle = if let Some(ref sock_path) = node_cfg.status_socket_path {
        let server = StatusServer::bind(sock_path.clone(), status_provider)?;
        tracing::info!(socket = %server.socket_path().display(), "status IPC ready");
        Some(server.spawn(bg_cancel.clone()))
    } else {
        None
    };

    for rt in &runtimes {
        rt.spawn_gossip_to_peers();
    }

    for id in &identities {
        tracing::info!(
            listen = %format!("{SCHEME}://{}", id.local_id),
            "irohnet identity running"
        );
    }
    tracing::info!(
        identities = identities.len(),
        "irohnet running; press Ctrl-C to stop"
    );

    const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let any_endpoint_closed = async {
        let futs: Vec<_> = identities
            .iter()
            .map(|id| Box::pin(id.iroh.endpoint().closed()))
            .collect();
        let _ = select_all(futs).await;
    };

    tokio::select! {
        res = wait_for_shutdown_signal() => {
            res?;
            tracing::info!("shutdown signal received, stopping irohnet...");
            shutdown_all(bg_cancel, status_handle, identities, SHUTDOWN_TIMEOUT, true).await;
            Ok(())
        }
        () = any_endpoint_closed => {
            tracing::error!("an iroh QUIC endpoint closed unexpectedly; exiting so supervisor can restart");
            shutdown_all(bg_cancel, status_handle, identities, SHUTDOWN_TIMEOUT, false).await;
            bail!("iroh QUIC endpoint closed unexpectedly");
        }
    }
}

#[allow(clippy::type_complexity)]
async fn start_bundle_mode(
    node_cfg: &NodeConfig,
    factory: &NativeInstanceFactory,
    started_at: Instant,
    bg_cancel: &CancellationToken,
) -> anyhow::Result<(
    Vec<RunningIdentity>,
    bool,
    Ipv4Addr,
    String,
    Option<DnsCatalogHandle>,
    easytier_iroh::status::StatusProvider,
    Vec<Arc<BundleRuntime>>,
)> {
    let admin_pubkey = node_cfg
        .admin_pubkey
        .ok_or_else(|| anyhow::anyhow!("admin_pubkey missing in bundle mode"))?;
    let bundle_path = node_cfg
        .bundle_path
        .clone()
        .ok_or_else(|| anyhow::anyhow!("bundle_path missing in bundle mode"))?;
    let store = Arc::new(BundleStore::load(
        admin_pubkey,
        bundle_path,
        node_cfg.serial_state_path.clone(),
    )?);
    let initial_bundle = store.current();
    let compiled = Arc::new(CompiledPolicy::compile(initial_bundle.payload())?);
    let dns_catalog = node_cfg
        .dns_listen_addr
        .map(|_| DnsCatalogHandle::new(DnsCatalog::from_bundle(initial_bundle.payload())));

    let mut device_keys = Vec::with_capacity(1 + node_cfg.extra_key_paths.len());
    let mut seen_ids = HashSet::new();
    for key_path in node_cfg.all_key_paths() {
        let key = load_or_create_and_lock(key_path)?;
        ensure!(
            seen_ids.insert(key.endpoint_id()),
            "duplicate device endpoint ID {} across configured key files",
            key.endpoint_id()
        );
        device_keys.push(key);
    }
    let all_ids: Vec<EndpointId> = device_keys.iter().map(DeviceKey::endpoint_id).collect();

    let mut resolved_list = Vec::with_capacity(device_keys.len());
    for &local_id in &all_ids {
        let siblings: Vec<EndpointId> = all_ids
            .iter()
            .copied()
            .filter(|&id| id != local_id)
            .collect();
        let resolved =
            node_cfg.resolve_with_bundle_excluding(local_id, &initial_bundle, &siblings, false)?;
        resolved_list.push(resolved);
    }

    let primary_vip = resolved_list
        .first()
        .map(|r| r.virtual_ipv4.address())
        .ok_or_else(|| anyhow::anyhow!("no device identities configured"))?;
    let dns_allowed_ip = if let Some(dns_addr) = node_cfg.dns_listen_addr {
        if dns_addr.ip().is_loopback() {
            primary_vip
        } else if let Some(matched) = resolved_list
            .iter()
            .find(|r| IpAddr::V4(r.virtual_ipv4.address()) == dns_addr.ip())
        {
            matched.virtual_ipv4.address()
        } else {
            bail!(
                "dns_listen_addr {dns_addr} must be loopback or one of this host's bundle virtual_ipv4 addresses"
            );
        }
    } else {
        primary_vip
    };
    let effective_dns_tld = resolved_list
        .first()
        .map(|r| r.dns_tld.clone())
        .unwrap_or_else(|| node_cfg.effective_dns_tld(None));
    let has_relays = !initial_bundle.payload().relay_urls.is_empty();

    let mut running = Vec::with_capacity(device_keys.len());
    let mut hosted = Vec::with_capacity(device_keys.len());
    let mut runtimes = Vec::with_capacity(device_keys.len());

    for (idx, (device_key, resolved)) in device_keys.into_iter().zip(resolved_list).enumerate() {
        let local_id = device_key.endpoint_id();
        let sibling_set: HashSet<EndpointId> = all_ids
            .iter()
            .copied()
            .filter(|&id| id != local_id)
            .collect();
        tracing::info!(
            hostname = %resolved.hostname,
            endpoint_id = %local_id,
            virtual_ipv4 = %resolved.virtual_ipv4,
            mtu = node_cfg.mtu,
            bundle_serial = initial_bundle.serial(),
            relays = resolved.relay_urls.len(),
            peers = resolved.peers.len(),
            dial_peers = resolved.dial_peers.len(),
            policy_rules = initial_bundle.payload().policy.rules.len(),
            cohosted = all_ids.len(),
            "starting irohnet identity (signed-bundle + mesh guard)"
        );
        let guard = Arc::new(MeshGuard::new(local_id, compiled.clone()));
        let ep_cfg = node_cfg.to_bundle_endpoint_config(device_key.secret_key().clone(), &resolved);
        let iroh = IrohEndpoint::bind(ep_cfg)
            .await
            .with_context(|| format!("failed to start iroh endpoint for {local_id}"))?;
        let registry = Arc::new(ConnectionRegistry::with_allowlist(iroh.allowlist().clone()));
        let runtime = BundleRuntime::with_siblings(
            local_id,
            iroh.clone(),
            store.clone(),
            guard,
            registry,
            if idx == 0 { dns_catalog.clone() } else { None },
            sibling_set,
        );
        let transport = build_guarded_external_transport(&iroh, runtime.clone());
        let et_config = node_cfg.to_bundle_easytier_config(local_id, &resolved)?;
        let instance = factory
            .create_with_external_transport(et_config, transport)
            .with_context(|| format!("failed to create EasyTier instance for {local_id}"))?;
        attach_instance_dial_sync(&runtime, &instance);

        runtimes.push(runtime.clone());
        hosted.push(HostedBundleIdentity {
            local_id,
            runtime,
            resolved,
        });
        running.push(RunningIdentity {
            local_id,
            device_key,
            iroh,
            instance,
        });
    }

    BundleRuntime::link_cohosted(&runtimes);
    for (idx, rt) in runtimes.iter().enumerate() {
        rt.spawn_background_tasks_with_watcher(bg_cancel.clone(), idx == 0);
    }

    let status_provider = build_bundle_status_provider(started_at, node_cfg, hosted);
    Ok((
        running,
        has_relays,
        dns_allowed_ip,
        effective_dns_tld,
        dns_catalog,
        status_provider,
        runtimes,
    ))
}

#[allow(clippy::type_complexity)]
async fn start_static_mode(
    node_cfg: &NodeConfig,
    factory: &NativeInstanceFactory,
    started_at: Instant,
) -> anyhow::Result<(
    Vec<RunningIdentity>,
    bool,
    Ipv4Addr,
    String,
    Option<DnsCatalogHandle>,
    easytier_iroh::status::StatusProvider,
    Vec<Arc<BundleRuntime>>,
)> {
    let device_key = load_or_create_and_lock(&node_cfg.key_path)?;
    let local_id = device_key.endpoint_id();
    let virtual_ipv4 = node_cfg
        .virtual_ipv4
        .ok_or_else(|| anyhow::anyhow!("virtual_ipv4 missing in validated static config"))?;
    let dns_catalog = node_cfg.dns_listen_addr.map(|_| {
        DnsCatalogHandle::new(DnsCatalog::from_entries([(
            node_cfg.hostname.clone(),
            virtual_ipv4.address(),
        )]))
    });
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
    let iroh = IrohEndpoint::bind(node_cfg.to_endpoint_config(device_key.secret_key().clone())?)
        .await
        .context("failed to start iroh endpoint")?;
    let transport = build_external_transport(&iroh);
    let et_config = node_cfg.to_easytier_config(local_id)?;
    let instance = factory
        .create_with_external_transport(et_config, transport)
        .context("failed to create EasyTier instance")?;
    let status_provider = build_static_status_provider(local_id, started_at, node_cfg);
    Ok((
        vec![RunningIdentity {
            local_id,
            device_key,
            iroh,
            instance,
        }],
        has_relays,
        virtual_ipv4.address(),
        node_cfg.effective_dns_tld(None),
        dns_catalog,
        status_provider,
        Vec::new(),
    ))
}

async fn shutdown_all(
    bg_cancel: CancellationToken,
    status_handle: Option<tokio::task::JoinHandle<()>>,
    identities: Vec<RunningIdentity>,
    timeout: std::time::Duration,
    close_endpoints: bool,
) {
    bg_cancel.cancel();
    if let Some(handle) = status_handle {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
    }
    for id in identities {
        let _ = tokio::time::timeout(timeout, id.instance.stop()).await;
        if close_endpoints {
            let _ = tokio::time::timeout(timeout, id.iroh.close()).await;
        }
        drop(id.device_key);
    }
}
