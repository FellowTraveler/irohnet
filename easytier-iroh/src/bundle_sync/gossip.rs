//! Outbound peer gossip scheduling with exponential backoff and background task wiring.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

use super::{BundleRuntime, watcher::disk_watch_loop};
use crate::bundle::ApplyOutcome;

const PERIODIC_GOSSIP_INTERVAL: Duration = Duration::from_secs(15);
const MAX_PEER_BACKOFF: Duration = Duration::from_secs(120);

impl BundleRuntime {
    /// Concurrently gossips the active signed bundle to all allowed peers
    /// with per-peer deduplication, exponential backoff for unreachable peers,
    /// and bounded concurrency.
    pub fn spawn_gossip_to_peers(self: &Arc<Self>) {
        self.spawn_gossip_inner(true);
    }

    pub(super) fn spawn_gossip_inner(self: &Arc<Self>, force: bool) {
        if self.cancel.is_cancelled() {
            return;
        }
        let now = Instant::now();
        let peers: Vec<EndpointId> = self.iroh.allowlist().snapshot().into_iter().collect();
        for peer_id in peers {
            if !force {
                let backoff = self.peer_backoff.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(&(_, next_try)) = backoff.get(&peer_id)
                    && now < next_try
                {
                    continue;
                }
            }
            let inserted = self
                .outbound_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(peer_id);
            if !inserted {
                continue;
            }
            let rt = self.clone();
            tokio::spawn(async move {
                struct OutboundGuard {
                    rt: Arc<BundleRuntime>,
                    peer: EndpointId,
                }
                impl Drop for OutboundGuard {
                    fn drop(&mut self) {
                        self.rt
                            .outbound_peers
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&self.peer);
                    }
                }
                let _guard = OutboundGuard {
                    rt: rt.clone(),
                    peer: peer_id,
                };
                let permit = tokio::select! {
                    biased;
                    () = rt.cancel.cancelled() => return,
                    p = rt.outbound_sem.clone().acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => return,
                    },
                };
                match rt.sync_with_peer(peer_id).await {
                    Ok(()) => {
                        rt.peer_backoff
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&peer_id);
                    }
                    Err(err) => {
                        let mut backoff = rt.peer_backoff.lock().unwrap_or_else(|e| e.into_inner());
                        let failures = backoff
                            .get(&peer_id)
                            .map_or(1, |(n, _)| n.saturating_add(1));
                        let shift = failures.saturating_sub(1).min(4);
                        let delay =
                            (PERIODIC_GOSSIP_INTERVAL * (1u32 << shift)).min(MAX_PEER_BACKOFF);
                        backoff.insert(peer_id, (failures, Instant::now() + delay));
                        tracing::debug!(
                            remote = %peer_id.fmt_short(),
                            failures,
                            next_retry_secs = delay.as_secs(),
                            %err,
                            "bundle gossip to peer did not complete"
                        );
                    }
                }
                drop(permit);
            });
        }
    }

    /// Spawns background tasks for local bundle file reload and periodic gossip.
    pub fn spawn_background_tasks(self: &Arc<Self>, cancel: CancellationToken) {
        self.spawn_background_tasks_with_watcher(cancel, true);
    }

    /// Spawns periodic gossip and (optionally) the disk file watcher. Co-hosted
    /// secondary identities pass `watch_disk = false` so only one watcher runs.
    pub fn spawn_background_tasks_with_watcher(
        self: &Arc<Self>,
        cancel: CancellationToken,
        watch_disk: bool,
    ) {
        let child_cancel = self.cancel.clone();
        let parent_cancel = cancel.clone();
        tokio::spawn(async move {
            parent_cancel.cancelled().await;
            child_cancel.cancel();
        });

        if watch_disk {
            let rt_disk = self.clone();
            let cancel_disk = cancel.clone();
            tokio::spawn(async move {
                disk_watch_loop(rt_disk, cancel_disk).await;
            });
        }

        let rt_gossip = self.clone();
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + PERIODIC_GOSSIP_INTERVAL;
            let mut interval = tokio::time::interval_at(start, PERIODIC_GOSSIP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        rt_gossip.spawn_gossip_inner(false);
                    }
                }
            }
        });
    }

    /// Links co-hosted runtimes sharing one [`BundleStore`] so any verified
    /// bundle update received by one identity propagates immediately to all
    /// siblings in the same process.
    pub fn link_cohosted(runtimes: &[Arc<Self>]) {
        for (i, rt) in runtimes.iter().enumerate() {
            let mut peers = rt.cohosted.lock().unwrap_or_else(|e| e.into_inner());
            peers.clear();
            for (j, other) in runtimes.iter().enumerate() {
                if i != j {
                    peers.push(Arc::downgrade(other));
                }
            }
        }
    }

    pub(super) fn notify_cohosted_runtimes(&self) {
        let siblings: Vec<Arc<BundleRuntime>> = {
            let mut guard = self.cohosted.lock().unwrap_or_else(|e| e.into_inner());
            let mut live = Vec::new();
            guard.retain(|w| {
                if let Some(strong) = w.upgrade() {
                    live.push(strong);
                    true
                } else {
                    false
                }
            });
            live
        };
        for sibling in siblings {
            match sibling.apply_latest_local_only() {
                Ok(true) => sibling.spawn_gossip_to_peers(),
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(
                        local_id = %sibling.local_id.fmt_short(),
                        %err,
                        "failed to propagate verified bundle to co-hosted identity"
                    );
                }
            }
        }
    }

    pub(super) async fn ingest_peer_bundle_async(
        self: &Arc<Self>,
        remote: EndpointId,
        peer_bytes: Vec<u8>,
    ) {
        let store = self.store.clone();
        let res = match tokio::task::spawn_blocking(move || store.apply_network_bundle(&peer_bytes))
            .await
        {
            Ok(res) => res,
            Err(err) => {
                tracing::error!(remote = %remote.fmt_short(), %err, "bundle ingest task panicked");
                return;
            }
        };
        match res {
            Ok(ApplyOutcome::Applied(new_bundle)) => match self.apply_latest_from_store() {
                Ok(true) => self.spawn_gossip_to_peers(),
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(
                        remote = %remote.fmt_short(),
                        serial = new_bundle.serial(),
                        %err,
                        "failed to apply verified bundle from peer"
                    );
                }
            },
            Ok(ApplyOutcome::AlreadyCurrent { .. }) => {}
            Ok(ApplyOutcome::RejectedRollback { current, offered }) => {
                tracing::warn!(
                    remote = %remote.fmt_short(),
                    current,
                    offered,
                    "rejected older bundle replay from peer"
                );
            }
            Err(err) => {
                tracing::warn!(
                    remote = %remote.fmt_short(),
                    %err,
                    "rejected invalid or forged bundle from peer"
                );
            }
        }
    }
}
