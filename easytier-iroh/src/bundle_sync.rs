//! Peer-to-peer signed bundle synchronization over ALPN `irohnet/bundle/1`
//! and local bundle-file reload watcher (design decision D10).
//!
//! Uses a single unidirectional QUIC stream per direction (keeping
//! `MAX_CONCURRENT_BIDI_STREAMS = 0`) carrying a `u32` BE length-prefixed
//! signed bundle capped at [`MAX_BUNDLE_BYTES`] before allocation.

use std::{
    collections::HashSet,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, ensure};
use iroh::{
    EndpointId,
    endpoint::{Connection, RecvStream, SendStream, VarInt},
};
use tokio_util::sync::CancellationToken;

use crate::{
    BUNDLE_ALPN,
    bundle::{ApplyOutcome, BundleStore, MAX_BUNDLE_BYTES, SignedBundle},
    dns::{DnsCatalog, DnsCatalogHandle},
    endpoint::{IrohEndpoint, PeerHint},
    guard::MeshGuard,
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
};

const SYNC_IO_TIMEOUT: Duration = Duration::from_secs(10);
const DISK_POLL_INTERVAL: Duration = Duration::from_millis(1500);
const PERIODIC_GOSSIP_INTERVAL: Duration = Duration::from_secs(15);
const CODE_SYNC_DONE: VarInt = VarInt::from_u32(0);

/// Coordinates live bundle verification, policy updates, peer allowlist
/// replacement, connection revocation, and `irohnet/bundle/1` peer gossip.
#[derive(Debug)]
pub struct BundleRuntime {
    local_id: EndpointId,
    iroh: IrohEndpoint,
    store: Arc<BundleStore>,
    guard: Arc<MeshGuard>,
    registry: Arc<ConnectionRegistry>,
    dns_catalog: Option<DnsCatalogHandle>,
}

impl BundleRuntime {
    pub fn new(
        local_id: EndpointId,
        iroh: IrohEndpoint,
        store: Arc<BundleStore>,
        guard: Arc<MeshGuard>,
        registry: Arc<ConnectionRegistry>,
    ) -> Arc<Self> {
        Self::with_dns(local_id, iroh, store, guard, registry, None)
    }

    pub fn with_dns(
        local_id: EndpointId,
        iroh: IrohEndpoint,
        store: Arc<BundleStore>,
        guard: Arc<MeshGuard>,
        registry: Arc<ConnectionRegistry>,
        dns_catalog: Option<DnsCatalogHandle>,
    ) -> Arc<Self> {
        Arc::new(Self {
            local_id,
            iroh,
            store,
            guard,
            registry,
            dns_catalog,
        })
    }

    pub fn store(&self) -> &Arc<BundleStore> {
        &self.store
    }

    pub fn guard(&self) -> &Arc<MeshGuard> {
        &self.guard
    }

    pub fn registry(&self) -> &Arc<ConnectionRegistry> {
        &self.registry
    }

    /// Applies a newly verified bundle atomically to the allowlist, lookup
    /// table, mesh guard, and live connection registry.
    pub fn apply_verified_bundle(&self, bundle: &SignedBundle) -> anyhow::Result<()> {
        let payload = bundle.payload();
        let compiled = Arc::new(CompiledPolicy::compile(payload)?);
        let local_present = payload.device_by_id(&self.local_id).is_some();

        if !local_present {
            self.iroh.allowlist().replace(std::iter::empty());
            self.guard.update_policy(compiled);
            if let Some(ref dns) = self.dns_catalog {
                dns.update(DnsCatalog::default());
            }
            let closed = self.registry.close_all(b"local device revoked");
            tracing::warn!(
                serial = bundle.serial(),
                closed_conns = closed,
                "local device was removed by newer signed bundle; closed all peer connections"
            );
            return Ok(());
        }

        let allowed: HashSet<EndpointId> = payload
            .devices
            .iter()
            .map(|dev| dev.endpoint_id)
            .filter(|id| *id != self.local_id)
            .collect();

        let peer_hints: Vec<PeerHint> = payload
            .devices
            .iter()
            .filter(|dev| dev.endpoint_id != self.local_id)
            .map(|dev| PeerHint {
                id: dev.endpoint_id,
                direct_addrs: dev.direct_addrs.clone(),
            })
            .collect();

        self.iroh.allowlist().replace(allowed.iter().copied());
        self.iroh.sync_peers(&payload.relay_urls, &peer_hints);
        self.guard.update_policy(compiled);
        if let Some(ref dns) = self.dns_catalog {
            dns.update(DnsCatalog::from_bundle(payload));
        }
        let revoked_conns = self.registry.retain_allowed(&allowed);

        tracing::info!(
            serial = bundle.serial(),
            members = payload.devices.len(),
            revoked_conns,
            "applied signed bundle"
        );
        Ok(())
    }

    /// Handles an incoming `irohnet/bundle/1` connection from an allowed peer.
    pub async fn handle_incoming(self: Arc<Self>, conn: Connection) {
        let remote = conn.remote_id();
        let our_bytes = self.store.current().raw_bytes().to_vec();

        let send_task = send_bundle_stream(&conn, &our_bytes);
        let recv_task = recv_bundle_stream(&conn);
        let (send_res, recv_res) = tokio::join!(send_task, recv_task);

        if let Err(err) = send_res {
            tracing::debug!(remote = %remote.fmt_short(), %err, "failed sending bundle on incoming sync");
        }
        match recv_res {
            Ok(peer_bytes) => self.ingest_peer_bundle(remote, &peer_bytes),
            Err(err) => {
                tracing::debug!(remote = %remote.fmt_short(), %err, "failed reading bundle on incoming sync");
            }
        }
        conn.close(CODE_SYNC_DONE, b"bundle sync done");
    }

    /// Pushes our current signed bundle to `peer_id` over `irohnet/bundle/1`
    /// and applies any newer bundle the peer replies with.
    pub async fn sync_with_peer(self: &Arc<Self>, peer_id: EndpointId) -> anyhow::Result<()> {
        if peer_id == self.local_id || !self.iroh.allowlist().is_allowed(&peer_id) {
            return Ok(());
        }
        let conn = tokio::time::timeout(
            SYNC_IO_TIMEOUT,
            self.iroh.endpoint().connect(peer_id, BUNDLE_ALPN),
        )
        .await
        .context("timed out connecting for bundle sync")?
        .with_context(|| {
            format!(
                "failed to connect for bundle sync to {}",
                peer_id.fmt_short()
            )
        })?;

        let our_bytes = self.store.current().raw_bytes().to_vec();
        let (send_res, recv_res) = tokio::join!(
            send_bundle_stream(&conn, &our_bytes),
            recv_bundle_stream(&conn)
        );

        if let Ok(peer_bytes) = recv_res {
            self.ingest_peer_bundle(peer_id, &peer_bytes);
        }
        conn.close(CODE_SYNC_DONE, b"bundle sync done");
        send_res
    }

    /// Concurrently gossips the active signed bundle to all allowed peers.
    pub fn spawn_gossip_to_peers(self: &Arc<Self>) {
        let peers: Vec<EndpointId> = self.iroh.allowlist().snapshot().into_iter().collect();
        for peer_id in peers {
            let rt = self.clone();
            tokio::spawn(async move {
                if let Err(err) = rt.sync_with_peer(peer_id).await {
                    tracing::debug!(
                        remote = %peer_id.fmt_short(),
                        %err,
                        "bundle gossip to peer did not complete"
                    );
                }
            });
        }
    }

    /// Spawns background tasks for local bundle file reload and periodic gossip.
    pub fn spawn_background_tasks(self: &Arc<Self>, cancel: CancellationToken) {
        let rt_disk = self.clone();
        let cancel_disk = cancel.clone();
        tokio::spawn(async move {
            disk_watch_loop(rt_disk, cancel_disk).await;
        });

        let rt_gossip = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(PERIODIC_GOSSIP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        rt_gossip.spawn_gossip_to_peers();
                    }
                }
            }
        });
    }

    fn ingest_peer_bundle(self: &Arc<Self>, remote: EndpointId, peer_bytes: &[u8]) {
        match self.store.apply_network_bundle(peer_bytes) {
            Ok(ApplyOutcome::Applied(new_bundle)) => {
                if let Err(err) = self.apply_verified_bundle(&new_bundle) {
                    tracing::error!(
                        remote = %remote.fmt_short(),
                        serial = new_bundle.serial(),
                        %err,
                        "failed to apply verified bundle from peer"
                    );
                    return;
                }
                self.spawn_gossip_to_peers();
            }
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

async fn disk_watch_loop(rt: Arc<BundleRuntime>, cancel: CancellationToken) {
    let mut last_stamp = file_stamp(rt.store.bundle_path());
    let mut interval = tokio::time::interval(DISK_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = interval.tick() => {
                let stamp = file_stamp(rt.store.bundle_path());
                if stamp.is_some() && stamp != last_stamp {
                    last_stamp = stamp;
                    match rt.store.reload_from_disk() {
                        Ok(ApplyOutcome::Applied(new_bundle)) => {
                            if let Err(err) = rt.apply_verified_bundle(&new_bundle) {
                                tracing::error!(%err, "failed applying reloaded bundle from disk");
                            } else {
                                rt.spawn_gossip_to_peers();
                            }
                        }
                        Ok(ApplyOutcome::AlreadyCurrent { .. }) => {}
                        Ok(ApplyOutcome::RejectedRollback { current, offered }) => {
                            tracing::warn!(current, offered, "ignoring rollback bundle on disk");
                        }
                        Err(err) => {
                            tracing::warn!(%err, "ignoring invalid bundle update on disk");
                        }
                    }
                }
            }
        }
    }
}

fn file_stamp(path: &std::path::Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

async fn send_bundle_stream(conn: &Connection, bytes: &[u8]) -> anyhow::Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BUNDLE_BYTES,
        "bundle size {} out of bounds",
        bytes.len()
    );
    let mut stream: SendStream = tokio::time::timeout(SYNC_IO_TIMEOUT, conn.open_uni())
        .await
        .context("timed out opening bundle uni stream")?
        .context("failed to open bundle uni stream")?;
    let len_buf = (bytes.len() as u32).to_be_bytes();
    tokio::time::timeout(SYNC_IO_TIMEOUT, async {
        stream.write_all(&len_buf).await?;
        stream.write_all(bytes).await?;
        stream.finish()?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("timed out writing bundle stream")?
}

async fn recv_bundle_stream(conn: &Connection) -> anyhow::Result<Vec<u8>> {
    let mut stream: RecvStream = tokio::time::timeout(SYNC_IO_TIMEOUT, conn.accept_uni())
        .await
        .context("timed out waiting for peer bundle stream")?
        .context("failed to accept peer bundle stream")?;
    tokio::time::timeout(SYNC_IO_TIMEOUT, read_bundle_frame(&mut stream))
        .await
        .context("timed out reading peer bundle frame")?
}

async fn read_bundle_frame(stream: &mut RecvStream) -> anyhow::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("failed reading bundle length prefix")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_BUNDLE_BYTES).contains(&len),
        "peer offered bundle length {len} outside 1..={MAX_BUNDLE_BYTES}"
    );
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .context("failed reading bundle payload bytes")?;
    Ok(buf)
}
