//! `irohnet up` daemon startup, live status snapshot builder, and graceful shutdown.

use std::{collections::HashMap, net::Ipv4Addr, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{Context as _, bail};
use easytier::instance::factory::NativeInstanceFactory;
use easytier_core::{instance::manager::InstanceFactory as _, process_runtime::CoreProcessRuntime};
use easytier_iroh::{
    SCHEME, build_external_transport, build_guarded_external_transport,
    bundle::BundleStore,
    bundle_sync::BundleRuntime,
    config::{NodeConfig, ResolvedBundleConfig},
    dns::{DnsCatalog, DnsCatalogHandle, MeshDnsServer},
    endpoint::IrohEndpoint,
    guard::MeshGuard,
    key_store::load_or_create_and_lock,
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
    status::{GuardStatsSnapshot, PeerStatusEntry, StatusProvider, StatusServer, StatusSnapshot},
};
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

pub async fn cmd_up(config_path: PathBuf) -> anyhow::Result<()> {
    let node_cfg = NodeConfig::from_file(&config_path)?;
    let device_key = load_or_create_and_lock(&node_cfg.key_path)?;
    let local_id = device_key.endpoint_id();

    let started_at = Instant::now();
    let bg_cancel = CancellationToken::new();
    let (iroh, et_config, transport, has_relays, local_vip, dns_catalog, bundle_ctx) = if node_cfg
        .is_bundle_mode()
    {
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
        let resolved = node_cfg.resolve_with_bundle(local_id, &initial_bundle)?;
        let compiled = Arc::new(CompiledPolicy::compile(initial_bundle.payload())?);
        let guard = Arc::new(MeshGuard::new(local_id, compiled));
        let dns_catalog = node_cfg
            .dns_listen_addr
            .map(|_| DnsCatalogHandle::new(DnsCatalog::from_bundle(initial_bundle.payload())));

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
        let runtime = BundleRuntime::with_dns(
            local_id,
            iroh.clone(),
            store,
            guard,
            registry,
            dns_catalog.clone(),
        );
        runtime.spawn_background_tasks(bg_cancel.clone());

        let transport = build_guarded_external_transport(&iroh, runtime.clone());
        let et_config = node_cfg.to_bundle_easytier_config(local_id, &resolved)?;
        let local_vip = resolved.virtual_ipv4.address();
        (
            iroh,
            et_config,
            transport,
            has_relays,
            local_vip,
            dns_catalog,
            Some((runtime, resolved)),
        )
    } else {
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
        let iroh =
            IrohEndpoint::bind(node_cfg.to_endpoint_config(device_key.secret_key().clone())?)
                .await
                .context("failed to start iroh endpoint")?;
        let transport = build_external_transport(&iroh);
        let et_config = node_cfg.to_easytier_config(local_id)?;
        (
            iroh,
            et_config,
            transport,
            has_relays,
            virtual_ipv4.address(),
            dns_catalog,
            None,
        )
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

    // Bind mesh DNS AFTER instance.start() so binding the node's own local TUN
    // IPv4 (for per-interface Linux systemd-resolved split-DNS) succeeds once
    // the TUN interface address is assigned.
    let effective_dns_tld = bundle_ctx
        .as_ref()
        .map(|(_, resolved)| resolved.dns_tld.clone())
        .unwrap_or_else(|| node_cfg.effective_dns_tld(None));
    if let (Some(dns_addr), Some(catalog)) = (node_cfg.dns_listen_addr, dns_catalog) {
        let dns_server =
            bind_mesh_dns(dns_addr, local_vip, effective_dns_tld, catalog.clone()).await?;
        tracing::info!(
            listen = %dns_server.local_addr(),
            tld = %dns_server.tld(),
            entries = catalog.load().len(),
            "starting authoritative mesh DNS responder"
        );
        dns_server.spawn(bg_cancel.clone());
    }

    // Bind status socket AFTER instance.start() succeeds so startup errors
    // never leave a stale socket on disk. Works in both signed-bundle and static modes.
    let status_handle = if let Some(ref sock_path) = node_cfg.status_socket_path {
        let provider = build_status_provider(local_id, started_at, &node_cfg, &bundle_ctx);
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
        listen = %format!("{SCHEME}://{local_id}"),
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

fn build_status_provider(
    local_id: EndpointId,
    started_at: Instant,
    node_cfg: &NodeConfig,
    bundle_ctx: &Option<(Arc<BundleRuntime>, ResolvedBundleConfig)>,
) -> StatusProvider {
    let cfg_snap = node_cfg.clone();
    if let Some((rt_ref, initial_res)) = bundle_ctx {
        let rt = rt_ref.clone();
        let res_snap = initial_res.clone();
        Arc::new(move || {
            let bundle = rt.store().current();
            let payload = bundle.payload();
            let live: HashMap<_, _> = rt.registry().live_connections().into_iter().collect();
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
                dns_tld: cfg_snap.effective_dns_tld(Some(&payload.network_name)),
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
            dns_tld: cfg_snap.effective_dns_tld(None),
            advertise_routes: Vec::new(),
            peer_routes: Vec::new(),
            exit_node: false,
            using_exit_node: None,
            guard: None,
            peers: Vec::new(),
        })
    }
}

async fn bind_mesh_dns(
    listen_addr: std::net::SocketAddr,
    local_vip: Ipv4Addr,
    tld: String,
    catalog: DnsCatalogHandle,
) -> anyhow::Result<MeshDnsServer> {
    let attempts = if listen_addr.ip().is_loopback() {
        1
    } else {
        15
    };
    let mut last_err = None;
    for attempt in 0..attempts {
        match MeshDnsServer::bind_with_allowed_ip(
            listen_addr,
            Some(local_vip),
            tld.clone(),
            catalog.clone(),
        )
        .await
        {
            Ok(server) => return Ok(server),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < attempts {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to bind mesh DNS on {listen_addr}")))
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
