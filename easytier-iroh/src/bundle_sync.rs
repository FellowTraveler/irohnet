//! Peer-to-peer signed bundle synchronization over ALPN `irohnet/bundle/1`
//! and local bundle-file reload watcher (design decision D10).
//!
//! Uses a single unidirectional QUIC stream per direction (keeping
//! `MAX_CONCURRENT_BIDI_STREAMS = 0`) carrying a `u32` BE length-prefixed
//! signed bundle capped at [`MAX_BUNDLE_BYTES`] and read incrementally in
//! bounded chunks.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context as _, ensure};
use iroh::{
    EndpointId,
    endpoint::{Connection, RecvStream, SendStream, VarInt},
};
use tokio::sync::Semaphore;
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

const SYNC_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const DISK_POLL_INTERVAL: Duration = Duration::from_millis(1500);
const PERIODIC_GOSSIP_INTERVAL: Duration = Duration::from_secs(15);
const MAX_PEER_BACKOFF: Duration = Duration::from_secs(120);
const MAX_CONCURRENT_INCOMING_SYNCS: usize = 16;
const MAX_CONCURRENT_OUTBOUND_SYNCS: usize = 8;
const BUNDLE_READ_CHUNK_BYTES: usize = 16 * 1024;
const CODE_SYNC_DONE: VarInt = VarInt::from_u32(0);
const CODE_SYNC_BUSY: VarInt = VarInt::from_u32(0x1004);

/// Coordinates live bundle verification, serialized monotonic policy updates,
/// peer allowlist replacement, connection revocation, and `irohnet/bundle/1`
/// peer gossip.
#[derive(Debug)]
pub struct BundleRuntime {
    local_id: EndpointId,
    iroh: IrohEndpoint,
    store: Arc<BundleStore>,
    guard: Arc<MeshGuard>,
    registry: Arc<ConnectionRegistry>,
    dns_catalog: Option<DnsCatalogHandle>,
    /// Serializes runtime application and stores the highest applied bundle serial
    /// so concurrent updates can never roll back allowlist, policy, or DNS state.
    applied_serial: Mutex<u64>,
    incoming_sem: Arc<Semaphore>,
    incoming_peers: Mutex<HashSet<EndpointId>>,
    outbound_sem: Arc<Semaphore>,
    outbound_peers: Mutex<HashSet<EndpointId>>,
    peer_backoff: Mutex<HashMap<EndpointId, (u32, Instant)>>,
    cancel: CancellationToken,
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
        let initial_serial = store.current().serial();
        Arc::new(Self {
            local_id,
            iroh,
            store,
            guard,
            registry,
            dns_catalog,
            applied_serial: Mutex::new(initial_serial),
            incoming_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING_SYNCS)),
            incoming_peers: Mutex::new(HashSet::new()),
            outbound_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_OUTBOUND_SYNCS)),
            outbound_peers: Mutex::new(HashSet::new()),
            peer_backoff: Mutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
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

    /// Applies the store's latest verified bundle monotonically under `applied_serial`
    /// so concurrent callers can never overwrite a newer bundle with an older one.
    pub fn apply_latest_from_store(&self) -> anyhow::Result<bool> {
        let mut last_applied = self
            .applied_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let latest = self.store.current();
        if latest.serial() <= *last_applied {
            return Ok(false);
        }
        self.apply_verified_bundle_locked(&latest)?;
        *last_applied = latest.serial();
        Ok(true)
    }

    /// Applies a newly verified bundle monotonically to the allowlist, lookup
    /// table, mesh guard, DNS catalog, and live connection registry.
    pub fn apply_verified_bundle(&self, bundle: &SignedBundle) -> anyhow::Result<()> {
        let mut last_applied = self
            .applied_serial
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if bundle.serial() <= *last_applied {
            return Ok(());
        }
        self.apply_verified_bundle_locked(bundle)?;
        *last_applied = bundle.serial();
        Ok(())
    }

    fn apply_verified_bundle_locked(&self, bundle: &SignedBundle) -> anyhow::Result<()> {
        let payload = bundle.payload();
        let compiled = Arc::new(CompiledPolicy::compile(payload)?);
        let local_present = payload.device_by_id(&self.local_id).is_some();

        if !local_present {
            self.iroh.allowlist().replace(std::iter::empty());
            self.iroh.sync_peers(&payload.relay_urls, &[]);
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

        // Update allowlist BEFORE retaining connections so `ConnectionRegistry::register`
        // can never admit a revoked peer racing with `retain_allowed`.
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
    /// Bounded globally and per-peer to prevent concurrent sync DoS.
    pub async fn handle_incoming(self: Arc<Self>, conn: Connection) {
        let remote = conn.remote_id();
        if !self.iroh.allowlist().is_allowed(&remote) {
            conn.close(CODE_SYNC_BUSY, b"peer not allowed");
            return;
        }
        let Ok(_permit) = self.incoming_sem.clone().try_acquire_owned() else {
            conn.close(CODE_SYNC_BUSY, b"sync busy");
            return;
        };
        let inserted = self
            .incoming_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(remote);
        if !inserted {
            conn.close(CODE_SYNC_BUSY, b"peer sync already in flight");
            return;
        }
        struct PeerGuard<'a> {
            set: &'a Mutex<HashSet<EndpointId>>,
            peer: EndpointId,
        }
        impl Drop for PeerGuard<'_> {
            fn drop(&mut self) {
                self.set
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.peer);
            }
        }
        let _peer_guard = PeerGuard {
            set: &self.incoming_peers,
            peer: remote,
        };

        let our_bundle = self.store.current();
        let exchange = async {
            let send_task = send_bundle_stream(&conn, our_bundle.raw_bytes());
            let recv_task = recv_bundle_stream(&conn);
            tokio::join!(send_task, recv_task)
        };

        let res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                conn.close(CODE_SYNC_DONE, b"shutdown");
                return;
            }
            timed = tokio::time::timeout(SYNC_TOTAL_TIMEOUT, exchange) => timed,
        };

        match res {
            Ok((send_res, recv_res)) => {
                if let Err(err) = send_res {
                    tracing::debug!(remote = %remote.fmt_short(), %err, "failed sending bundle on incoming sync");
                }
                match recv_res {
                    Ok(peer_bytes) => self.ingest_peer_bundle_async(remote, peer_bytes).await,
                    Err(err) => {
                        tracing::debug!(remote = %remote.fmt_short(), %err, "failed reading bundle on incoming sync");
                    }
                }
            }
            Err(_) => {
                tracing::debug!(remote = %remote.fmt_short(), "timed out handling incoming bundle sync");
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

            match recv_res {
                Ok(peer_bytes) => self.ingest_peer_bundle_async(peer_id, peer_bytes).await,
                Err(err) => {
                    tracing::debug!(
                        remote = %peer_id.fmt_short(),
                        %err,
                        "failed reading bundle reply on outbound sync"
                    );
                }
            }
            // Wait briefly for the responder to finish applying our bundle and close
            // cleanly before tearing down the QUIC connection from our side.
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            conn.close(CODE_SYNC_DONE, b"bundle sync done");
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

    /// Concurrently gossips the active signed bundle to all allowed peers
    /// with per-peer deduplication, exponential backoff for unreachable peers,
    /// and bounded concurrency.
    pub fn spawn_gossip_to_peers(self: &Arc<Self>) {
        self.spawn_gossip_inner(true);
    }

    fn spawn_gossip_inner(self: &Arc<Self>, force: bool) {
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
        let child_cancel = self.cancel.clone();
        let parent_cancel = cancel.clone();
        tokio::spawn(async move {
            parent_cancel.cancelled().await;
            child_cancel.cancel();
        });

        let rt_disk = self.clone();
        let cancel_disk = cancel.clone();
        tokio::spawn(async move {
            disk_watch_loop(rt_disk, cancel_disk).await;
        });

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

    async fn ingest_peer_bundle_async(self: &Arc<Self>, remote: EndpointId, peer_bytes: Vec<u8>) {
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

async fn disk_watch_loop(rt: Arc<BundleRuntime>, cancel: CancellationToken) {
    let mut last_stamp = file_stamp(rt.store.bundle_path());
    let mut interval = tokio::time::interval(DISK_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = interval.tick() => {
                let path = rt.store.bundle_path().to_path_buf();
                let stamp = tokio::task::spawn_blocking(move || file_stamp(&path))
                    .await
                    .ok()
                    .flatten();
                if stamp.is_some() && stamp != last_stamp {
                    let store = rt.store.clone();
                    let reload_res = match tokio::task::spawn_blocking(move || store.reload_from_disk()).await {
                        Ok(res) => res,
                        Err(err) => {
                            tracing::error!(%err, "disk bundle reload task panicked");
                            continue;
                        }
                    };
                    match reload_res {
                        Ok(ApplyOutcome::Applied(_)) => {
                            last_stamp = stamp;
                            if let Err(err) = rt.apply_latest_from_store() {
                                tracing::error!(%err, "failed applying reloaded bundle from disk");
                            } else {
                                rt.spawn_gossip_to_peers();
                            }
                        }
                        Ok(ApplyOutcome::AlreadyCurrent { .. }) => {
                            last_stamp = stamp;
                        }
                        Ok(ApplyOutcome::RejectedRollback { current, offered }) => {
                            last_stamp = stamp;
                            tracing::warn!(current, offered, "ignoring rollback bundle on disk");
                        }
                        Err(err) => {
                            // Do NOT advance `last_stamp` on transient/torn read errors so the
                            // next tick retries once the file write completes.
                            tracing::warn!(%err, "ignoring invalid bundle update on disk; will retry");
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn file_stamp(path: &std::path::Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

async fn send_bundle_stream(conn: &Connection, bytes: &[u8]) -> anyhow::Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BUNDLE_BYTES,
        "bundle size {} out of bounds",
        bytes.len()
    );
    let mut stream: SendStream = conn
        .open_uni()
        .await
        .context("failed to open bundle uni stream")?;
    let len_buf = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len_buf).await?;
    stream.write_all(bytes).await?;
    stream.finish()?;
    // Wait until the peer acknowledges the full stream + FIN so a subsequent
    // `conn.close()` never truncates delivery of our bundle.
    let _ = stream.stopped().await;
    Ok(())
}

async fn recv_bundle_stream(conn: &Connection) -> anyhow::Result<Vec<u8>> {
    let mut stream: RecvStream = conn
        .accept_uni()
        .await
        .context("failed to accept peer bundle stream")?;
    read_bundle_frame(&mut stream).await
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
    // Read incrementally in bounded chunks so a 4-byte length prefix cannot trigger
    // a 256 KiB heap allocation before payload bytes actually arrive.
    let mut buf = Vec::with_capacity(len.min(BUNDLE_READ_CHUNK_BYTES));
    let mut scratch = [0u8; BUNDLE_READ_CHUNK_BYTES];
    while buf.len() < len {
        let want = (len - buf.len()).min(scratch.len());
        match stream
            .read(&mut scratch[..want])
            .await
            .context("failed reading bundle payload bytes")?
        {
            Some(0) | None => anyhow::bail!(
                "truncated bundle payload: expected {len} bytes, got {}",
                buf.len()
            ),
            Some(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }
    Ok(buf)
}
