//! Outbound peer gossip scheduling with exponential backoff and background task wiring.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

use super::{
    BundleRuntime,
    kademlia::{
        FORCED_RANDOM_PEERS, PERIODIC_RANDOM_PEERS, optimal_bucket_k, select_gossip_targets,
    },
    watcher::disk_watch_loop,
    wire::{
        CODE_SYNC_DONE, CODE_SYNC_FAILED, SYNC_TOTAL_TIMEOUT, recv_bundle_stream,
        send_bundle_stream,
    },
};
use crate::{BUNDLE_ALPN, bundle::ApplyOutcome};

const PERIODIC_GOSSIP_INTERVAL: Duration = Duration::from_secs(15);
const MAX_PEER_BACKOFF: Duration = Duration::from_secs(120);

impl BundleRuntime {
    /// Performs a bounded initial bundle sync against up to a small subset of
    /// known peers before opening data-plane tunnels so a restarted node learns
    /// of recent revocations or policy changes immediately.
    pub async fn sync_initial_bounded(self: &Arc<Self>, budget: Duration) {
        let candidates: Vec<EndpointId> = self.iroh.allowlist().snapshot().into_iter().collect();
        if candidates.is_empty() {
            return;
        }
        let targets = select_gossip_targets(
            self.local_id,
            &candidates,
            optimal_bucket_k(candidates.len().saturating_add(1)),
            FORCED_RANDOM_PEERS,
            true,
            |_| false,
        );
        let mut set = tokio::task::JoinSet::new();
        for peer_id in targets.into_iter().take(4) {
            let rt = self.clone();
            set.spawn(async move {
                let _ = rt.sync_with_peer(peer_id).await;
            });
        }
        let _ =
            tokio::time::timeout(budget, async { while set.join_next().await.is_some() {} }).await;
    }

    /// Concurrently gossips the active signed bundle to a Kademlia XOR-bucket
    /// $O(\log N)$ subset of allowed peers (plus random anti-entropy peers) with
    /// per-peer deduplication, backoff-aware failover, and bounded concurrency.
    pub fn spawn_gossip_to_peers(self: &Arc<Self>) {
        self.spawn_gossip_inner(true);
    }

    pub(super) fn spawn_gossip_inner(self: &Arc<Self>, force: bool) {
        if self.cancel.is_cancelled() {
            return;
        }
        let now = Instant::now();
        let candidates: Vec<EndpointId> = self.iroh.allowlist().snapshot().into_iter().collect();
        let random_extra = if force {
            FORCED_RANDOM_PEERS
        } else {
            PERIODIC_RANDOM_PEERS
        };
        let peers = {
            let backoff = self.peer_backoff.lock().unwrap_or_else(|e| e.into_inner());
            let bucket_k = optimal_bucket_k(candidates.len().saturating_add(1));
            select_gossip_targets(
                self.local_id,
                &candidates,
                bucket_k,
                random_extra,
                force,
                |peer_id| backoff.get(peer_id).is_some_and(|&(_, next)| now < next),
            )
        };
        for peer_id in peers {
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
            Ok(ApplyOutcome::RejectedEquivocation { serial }) => {
                tracing::error!(
                    remote = %remote.fmt_short(),
                    serial,
                    "rejected equivocating bundle with same serial but different signature from peer"
                );
            }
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

    /// Pushes our current signed bundle to `peer_id` over `irohnet/bundle/1`
    /// and applies any newer bundle the peer replies with.
    pub async fn sync_with_peer(self: &Arc<Self>, peer_id: EndpointId) -> anyhow::Result<()> {
        if peer_id == self.local_id
            || self.sibling_ids.contains(&peer_id)
            || !self.iroh.allowlist().is_allowed(&peer_id)
        {
            return Ok(());
        }
        let exchange = async {
            let conn = self
                .iroh
                .endpoint()
                .connect(peer_id, BUNDLE_ALPN)
                .await
                .with_context(|| {
                    format!(
                        "failed to connect for bundle sync to {}",
                        peer_id.fmt_short()
                    )
                })?;

            let our_bundle = self.store.current();
            let (send_res, recv_res) = tokio::join!(
                send_bundle_stream(&conn, our_bundle.raw_bytes()),
                recv_bundle_stream(&conn)
            );

            let received_ok = match recv_res {
                Ok(peer_bytes) => {
                    self.ingest_peer_bundle_async(peer_id, peer_bytes).await;
                    true
                }
                Err(err) => {
                    tracing::debug!(
                        remote = %peer_id.fmt_short(),
                        %err,
                        "failed reading bundle reply on outbound sync"
                    );
                    false
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            if received_ok {
                conn.close(CODE_SYNC_DONE, b"bundle sync done");
            } else {
                conn.close(CODE_SYNC_FAILED, b"bundle sync failed");
            }
            send_res
        };

        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Ok(()),
            timed = tokio::time::timeout(SYNC_TOTAL_TIMEOUT, exchange) => {
                timed.context("timed out during bundle sync")?
            }
        }
    }
}
