//! Live status snapshot provider for single- and multi-identity `irohnet up` daemons.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use easytier::instance::factory::{NativeCoreInstance, NativeInstanceFactory};
use easytier_iroh::{
    build_external_transport,
    bundle_sync::{BundleRuntime, LazyTunnelController, LazyTunnelOptions},
    config::{NodeConfig, ResolvedBundleConfig},
    dns::{DnsCatalog, DnsCatalogHandle, DnsForwardPolicy},
    endpoint::IrohEndpoint,
    key_store::{DeviceKey, load_or_create_and_lock},
    mglru::MglruConfig,
    status::{
        GuardStatsSnapshot, HostedIdentityStatus, PeerStatusEntry, StatusProvider, StatusSnapshot,
    },
};
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

pub(crate) struct RunningIdentity {
    pub(crate) local_id: EndpointId,
    pub(crate) device_key: DeviceKey,
    pub(crate) iroh: IrohEndpoint,
    pub(crate) instance: Arc<NativeCoreInstance>,
}

pub(crate) async fn shutdown_all(
    bg_cancel: CancellationToken,
    status_handle: Option<tokio::task::JoinHandle<()>>,
    identities: Vec<RunningIdentity>,
    timeout: Duration,
    close_endpoints: bool,
) {
    bg_cancel.cancel();
    if let Some(handle) = status_handle {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    for id in identities {
        let _ = tokio::time::timeout(timeout, id.instance.stop()).await;
        if close_endpoints {
            let _ = tokio::time::timeout(timeout, id.iroh.close()).await;
        }
        drop(id.device_key);
    }
}

pub(crate) struct HostedBundleIdentity {
    pub(crate) local_id: EndpointId,
    pub(crate) runtime: Arc<BundleRuntime>,
    pub(crate) resolved: ResolvedBundleConfig,
    pub(crate) tunnel_controller: Arc<LazyTunnelController>,
}

pub(crate) async fn attach_bundle_tunnel_controller(
    node_cfg: &NodeConfig,
    resolved: &ResolvedBundleConfig,
    runtime: &Arc<BundleRuntime>,
    instance: &Arc<NativeCoreInstance>,
    cancel: CancellationToken,
) -> Arc<LazyTunnelController> {
    let options = LazyTunnelOptions {
        mode: node_cfg.tunnel_mode,
        mglru: MglruConfig::from_limits(
            node_cfg.max_inactive_tunnels,
            Duration::from_secs(node_cfg.idle_tunnel_timeout_secs),
        ),
        exit_node_ip: resolved.exit_node_ip,
        exit_routes: resolved.exit_routes.clone(),
    };
    LazyTunnelController::attach(runtime, instance, options, cancel).await
}

pub(crate) fn build_bundle_status_provider(
    started_at: Instant,
    node_cfg: &NodeConfig,
    hosted: Vec<HostedBundleIdentity>,
) -> StatusProvider {
    let cfg_snap = node_cfg.clone();
    let hosted_ids: HashSet<EndpointId> = hosted.iter().map(|h| h.local_id).collect();
    Arc::new(move || {
        let Some(primary) = hosted.first() else {
            return StatusSnapshot {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                mode: "signed-bundle".to_owned(),
                hostname: String::new(),
                endpoint_id: String::new(),
                virtual_ipv4: String::new(),
                uptime_secs: started_at.elapsed().as_secs(),
                bundle_serial: None,
                bundle_equivocations: 0,
                policy_rules: 0,
                dns_listen: cfg_snap.dns_listen_addr.map(|a| a.to_string()),
                dns_tld: cfg_snap.effective_dns_tld(None),
                advertise_routes: Vec::new(),
                peer_routes: Vec::new(),
                exit_node: false,
                using_exit_node: None,
                guard: None,
                peers: Vec::new(),
                extra_identities: Vec::new(),
            };
        };

        let bundle = primary.runtime.store().current();
        let payload = bundle.payload();
        let live: HashMap<_, _> = primary
            .runtime
            .registry()
            .live_connections()
            .into_iter()
            .collect();
        let local_dev = payload.device_by_id(&primary.local_id);
        let hostname = local_dev
            .map(|d| d.name.clone())
            .unwrap_or_else(|| format!("{} (revoked)", primary.resolved.hostname));
        let virtual_ipv4 = local_dev
            .map(|d| format!("{}/{}", d.ipv4, payload.subnet.network_length()))
            .unwrap_or_else(|| primary.resolved.virtual_ipv4.to_string());
        let advertise_routes = local_dev
            .map(|d| d.advertise_routes.iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let peer_routes = if cfg_snap.accept_routes {
            payload
                .devices
                .iter()
                .filter(|d| !hosted_ids.contains(&d.endpoint_id))
                .flat_map(|d| d.advertise_routes.iter().map(ToString::to_string))
                .collect()
        } else {
            Vec::new()
        };
        let exit_node = local_dev.is_some_and(|d| d.exit_node);
        let policy_peers = primary
            .runtime
            .guard()
            .policy()
            .policy_peers(primary.local_id);
        let lazy_active = primary.tunnel_controller.is_lazy_active();
        let peers = payload
            .devices
            .iter()
            .filter(|d| !hosted_ids.contains(&d.endpoint_id))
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
                    path: if !policy_peers.contains(&d.endpoint_id) {
                        "policy-isolated".to_owned()
                    } else if lazy_active {
                        "idle (on-demand)".to_owned()
                    } else {
                        "disconnected".to_owned()
                    },
                    remote_addr: None,
                    max_datagram: None,
                },
            })
            .collect();
        let extra_identities = hosted
            .iter()
            .skip(1)
            .map(|entry| {
                let dev = payload.device_by_id(&entry.local_id);
                let name = dev
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| format!("{} (revoked)", entry.resolved.hostname));
                let vip = dev
                    .map(|d| format!("{}/{}", d.ipv4, payload.subnet.network_length()))
                    .unwrap_or_else(|| entry.resolved.virtual_ipv4.to_string());
                HostedIdentityStatus {
                    hostname: name,
                    endpoint_id: entry.local_id.to_string(),
                    virtual_ipv4: vip,
                    connected_peers: entry.runtime.registry().live_connections().len(),
                    guard: Some(GuardStatsSnapshot::capture(entry.runtime.guard().stats())),
                }
            })
            .collect();

        StatusSnapshot {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            mode: "signed-bundle".to_owned(),
            hostname,
            endpoint_id: primary.local_id.to_string(),
            virtual_ipv4,
            uptime_secs: started_at.elapsed().as_secs(),
            bundle_serial: Some(bundle.serial()),
            bundle_equivocations: primary.runtime.store().equivocation_count(),
            policy_rules: payload.policy.rules.len(),
            dns_listen: cfg_snap.dns_listen_addr.map(|a| a.to_string()),
            dns_tld: cfg_snap.effective_dns_tld(Some(&payload.network_name)),
            advertise_routes,
            peer_routes,
            exit_node,
            using_exit_node: primary.resolved.exit_node_ip.map(|ip| ip.to_string()),
            guard: Some(GuardStatsSnapshot::capture(primary.runtime.guard().stats())),
            peers,
            extra_identities,
        }
    })
}

#[allow(clippy::type_complexity)]
pub(crate) async fn start_static_mode(
    node_cfg: &NodeConfig,
    factory: &NativeInstanceFactory,
    started_at: Instant,
) -> anyhow::Result<(
    Vec<RunningIdentity>,
    bool,
    Ipv4Addr,
    DnsForwardPolicy,
    String,
    Option<DnsCatalogHandle>,
    StatusProvider,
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
    let dns_forward_policy = DnsForwardPolicy {
        local_id,
        local_vips: vec![virtual_ipv4.address()],
        outbound_bind_ip: Some(virtual_ipv4.address()),
        guard: None,
        no_tun: node_cfg.no_tun,
    };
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
        dns_forward_policy,
        node_cfg.effective_dns_tld(None),
        dns_catalog,
        status_provider,
        Vec::new(),
    ))
}

pub(crate) fn build_static_status_provider(
    local_id: EndpointId,
    started_at: Instant,
    node_cfg: &NodeConfig,
) -> StatusProvider {
    let cfg_snap = node_cfg.clone();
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
        bundle_equivocations: 0,
        policy_rules: 0,
        dns_listen: cfg_snap.dns_listen_addr.map(|a| a.to_string()),
        dns_tld: cfg_snap.effective_dns_tld(None),
        advertise_routes: Vec::new(),
        peer_routes: Vec::new(),
        exit_node: false,
        using_exit_node: None,
        guard: None,
        peers: Vec::new(),
        extra_identities: Vec::new(),
    })
}

pub(crate) async fn bind_mesh_dns(
    listen_addr: std::net::SocketAddr,
    local_vip: std::net::Ipv4Addr,
    tld: String,
    catalog: easytier_iroh::dns::DnsCatalogHandle,
    forward_policy: Option<easytier_iroh::dns::DnsForwardPolicy>,
) -> anyhow::Result<easytier_iroh::dns::MeshDnsServer> {
    let attempts = if listen_addr.ip().is_loopback() {
        1
    } else {
        15
    };
    let mut last_err = None;
    for attempt in 0..attempts {
        match easytier_iroh::dns::MeshDnsServer::bind_with_allowed_ip(
            listen_addr,
            Some(local_vip),
            tld.clone(),
            catalog.clone(),
        )
        .await
        {
            Ok(server) => {
                return Ok(match forward_policy {
                    Some(policy) => server.with_forward_policy(policy),
                    None => server,
                });
            }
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

pub(crate) async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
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
