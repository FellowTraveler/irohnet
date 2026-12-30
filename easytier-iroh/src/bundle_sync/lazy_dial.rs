//! On-demand (lazy) EasyTier data-plane dialing backed by [`MglruPeerPool`].
//!
//! Hooks into EasyTier's outbound `NicPacketFilter` pipeline, `MeshGuard`'s
//! zero-lock data-activity hook, and `BundleRuntime`'s policy hot-reload
//! callback to dial policy-permitted peers on first packet, replay the initial
//! burst once routed, keep frequently used peers warm via MGLRU, and tear down
//! cold/idle tunnels automatically.

use std::{
    collections::HashSet,
    net::Ipv4Addr,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use cidr::Ipv4Cidr;
use easytier::instance::factory::NativeCoreInstance;
use easytier_core::{packet::ZCPacket, peers::NicPacketFilter};
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

use super::{BundleRuntime, dial_sync::sync_instance_connectors, packet_queue::LazyPacketQueue};
use crate::{
    endpoint_url,
    mglru::{MglruConfig, MglruPeerPool, TunnelPoolMode},
    packet_parse::parse_ipv4_packet,
    policy::CompiledPolicy,
};

const PASSIVE_ACTIVITY_MIN_INTERVAL: Duration = Duration::from_millis(250);

/// Configuration for attaching a [`LazyTunnelController`] to an identity.
#[derive(Debug, Clone)]
pub struct LazyTunnelOptions {
    pub mode: TunnelPoolMode,
    pub mglru: MglruConfig,
    pub exit_node_ip: Option<Ipv4Addr>,
    pub exit_routes: Vec<Ipv4Cidr>,
}

/// Coordinates on-demand peer dialing, MGLRU working-set retention, initial
/// burst replay, and idle tunnel teardown for one hosted identity.
pub struct LazyTunnelController {
    local_id: EndpointId,
    mode: TunnelPoolMode,
    exit_node_ip: Option<Ipv4Addr>,
    exit_routes: Vec<Ipv4Cidr>,
    policy_peers: Mutex<HashSet<EndpointId>>,
    pool: Mutex<MglruPeerPool>,
    queue: Arc<LazyPacketQueue>,
    runtime: Weak<BundleRuntime>,
    instance: Weak<NativeCoreInstance>,
    cancel: CancellationToken,
}

impl LazyTunnelController {
    /// Attaches an on-demand + MGLRU tunnel controller to `runtime` and
    /// `instance`, wiring the outbound NIC filter, `MeshGuard` activity hook,
    /// bundle hot-reload sync, and background idle reaper.
    pub async fn attach(
        runtime: &Arc<BundleRuntime>,
        instance: &Arc<NativeCoreInstance>,
        options: LazyTunnelOptions,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        let local_id = runtime.local_id;
        let initial_policy_peers: HashSet<EndpointId> = runtime
            .guard()
            .policy()
            .policy_peers(local_id)
            .into_iter()
            .filter(|id| *id != local_id && !runtime.sibling_ids.contains(id))
            .collect();

        let now = Instant::now();
        let mut pool = MglruPeerPool::new(options.mglru, now);
        if !options
            .mode
            .is_lazy_for(initial_policy_peers.len(), options.mglru.max_inactive)
        {
            for &peer in &initial_policy_peers {
                pool.seed_inactive(peer, now, true);
            }
        }

        let controller = Arc::new(Self {
            local_id,
            mode: options.mode,
            exit_node_ip: options.exit_node_ip,
            exit_routes: options.exit_routes,
            policy_peers: Mutex::new(initial_policy_peers),
            pool: Mutex::new(pool),
            queue: Arc::new(LazyPacketQueue::default()),
            runtime: Arc::downgrade(runtime),
            instance: Arc::downgrade(instance),
            cancel: cancel.clone(),
        });

        instance
            .peer_manager()
            .add_nic_packet_process_pipeline(Box::new(controller.clone()))
            .await;

        let weak_act = Arc::downgrade(&controller);
        runtime
            .guard()
            .set_data_activity_hook(Arc::new(move |peer| {
                if let Some(ctrl) = weak_act.upgrade() {
                    ctrl.on_data_activity(peer);
                }
            }));

        let weak_sync = Arc::downgrade(&controller);
        runtime.set_dial_peers_sync(Arc::new(move |desired| {
            if let Some(ctrl) = weak_sync.upgrade() {
                ctrl.on_bundle_updated(desired);
            }
        }));

        controller.spawn_idle_reaper(cancel);
        controller
    }

    /// Returns `true` if lazy dialing + MGLRU eviction is currently active.
    pub fn is_lazy_active(&self) -> bool {
        let policy_count = self
            .policy_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        let threshold = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config()
            .max_inactive;
        self.mode.is_lazy_for(policy_count, threshold)
    }

    /// Returns the number of peers currently tracked in the tunnel pool.
    pub fn active_pool_len(&self) -> usize {
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns the configured maximum inactive standby tunnel count.
    pub fn max_inactive_tunnels(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_inactive()
    }

    /// Runs one idle-reap cycle immediately at `now` (used by the background
    /// reaper and deterministic tests).
    pub fn reap_at(&self, now: Instant) -> Vec<EndpointId> {
        self.queue.prune_expired(now);
        if !self.is_lazy_active() {
            return Vec::new();
        }
        let evicted = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reap_idle(now);
        if !evicted.is_empty() {
            self.evict_peers(&evicted);
        }
        evicted
    }

    fn on_data_activity(&self, peer: EndpointId) {
        let now = Instant::now();
        if !self.is_lazy_active() {
            self.pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_activity_no_evict(peer, now, PASSIVE_ACTIVITY_MIN_INTERVAL);
            return;
        }
        let evicted = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            pool.touch_throttled(peer, now, PASSIVE_ACTIVITY_MIN_INTERVAL)
                .evicted
        };
        if !evicted.is_empty() {
            self.evict_peers(&evicted);
        }
    }

    fn on_bundle_updated(&self, new_policy_peers: &HashSet<EndpointId>) {
        let was_lazy = self.is_lazy_active();
        {
            let mut peers = self.policy_peers.lock().unwrap_or_else(|e| e.into_inner());
            *peers = new_policy_peers.clone();
        }
        let now_lazy = self.is_lazy_active();

        if !now_lazy {
            let now = Instant::now();
            {
                let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                pool.retain_allowed(new_policy_peers);
                for &peer in new_policy_peers {
                    pool.seed_inactive(peer, now, true);
                }
            }
            if let Some(inst) = self.instance.upgrade() {
                sync_instance_connectors(&inst, new_policy_peers);
            }
            return;
        }

        let mut evicted = {
            let now = Instant::now();
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let mut removed = pool.retain_allowed(new_policy_peers);
            if !was_lazy {
                removed.extend(pool.trim_inactive(now));
            }
            removed
        };
        if !evicted.is_empty() {
            evicted.sort_unstable();
            evicted.dedup();
            self.evict_peers(&evicted);
        }
    }

    fn evict_peers(&self, peers: &[EndpointId]) {
        let inst = self.instance.upgrade();
        let rt = self.runtime.upgrade();
        self.queue.remove_peers(peers);
        for &peer in peers {
            if let Some(ref inst) = inst
                && let Ok(url) = endpoint_url(peer)
            {
                inst.remove_connector(&url);
            }
            if let Some(ref rt) = rt {
                let closed = rt.registry().close_idle_peer(&peer);
                tracing::info!(
                    peer = %peer.fmt_short(),
                    closed_conns = closed,
                    "evicted idle/cold peer tunnel from MGLRU pool"
                );
            }
        }
    }

    fn resolve_target_peer(&self, dst_ip: Ipv4Addr, policy: &CompiledPolicy) -> Option<EndpointId> {
        let permitted = self.policy_peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(owner) = policy.owner_of_ip(dst_ip) {
            return (owner != self.local_id && permitted.contains(&owner)).then_some(owner);
        }
        if policy.subnet().contains(&dst_ip) {
            return None;
        }
        if let Some(&router) = permitted
            .iter()
            .find(|peer| policy.advertises_ip(peer, dst_ip))
        {
            return Some(router);
        }
        if self.exit_routes.iter().any(|cidr| cidr.contains(&dst_ip))
            && let Some(exit_ip) = self.exit_node_ip
            && let Some(exit_id) = policy.owner_of_ip(exit_ip)
            && permitted.contains(&exit_id)
        {
            return Some(exit_id);
        }
        None
    }

    fn spawn_idle_reaper(self: &Arc<Self>, cancel: CancellationToken) {
        let active_window = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config()
            .active_window;
        let tick_every = (active_window / 2).clamp(Duration::from_secs(1), Duration::from_secs(10));
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tick_every);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let Some(ctrl) = weak.upgrade() else {
                            break;
                        };
                        ctrl.reap_at(Instant::now());
                    }
                }
            }
        });
    }
}

#[async_trait::async_trait]
impl NicPacketFilter for LazyTunnelController {
    async fn try_process_packet_from_nic(&self, data: ZCPacket) -> Option<ZCPacket> {
        if !self.is_lazy_active() {
            return Some(data);
        }
        let Ok(parsed) = parse_ipv4_packet(data.payload()) else {
            return Some(data);
        };
        let (Some(rt), Some(inst)) = (self.runtime.upgrade(), self.instance.upgrade()) else {
            return Some(data);
        };
        let policy = rt.guard().policy();
        let Some(target) = self.resolve_target_peer(parsed.dst_ip, &policy) else {
            return Some(data);
        };

        let now = Instant::now();
        let outcome = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch_outbound_throttled(target, now, PASSIVE_ACTIVITY_MIN_INTERVAL);
        if !outcome.evicted.is_empty() {
            self.evict_peers(&outcome.evicted);
        }
        if outcome.should_dial
            && let Ok(url) = endpoint_url(target)
        {
            if let Err(err) = inst.add_connector(url) {
                tracing::warn!(peer = %target.fmt_short(), %err, "lazy dial add_connector failed");
            } else {
                tracing::info!(peer = %target.fmt_short(), "lazy-dialing peer on demand");
            }
        }

        let (dst_peers, _) = inst
            .peer_manager()
            .get_msg_dst_peer_ipv4(&parsed.dst_ip)
            .await;
        if dst_peers.is_empty() {
            self.queue.enqueue_and_spawn_replay(
                target,
                parsed.dst_ip,
                data.payload(),
                now,
                self.instance.clone(),
                self.cancel.clone(),
            );
        }
        Some(data)
    }
}
