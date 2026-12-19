//! Peer-to-peer signed bundle synchronization over ALPN `irohnet/bundle/1`
//! and local bundle-file reload watcher (design decision D10).
//!
//! Uses a single unidirectional QUIC stream per direction (keeping
//! `MAX_CONCURRENT_BIDI_STREAMS = 0`) carrying a `u32` BE length-prefixed
//! signed bundle capped at [`MAX_BUNDLE_BYTES`](crate::bundle::MAX_BUNDLE_BYTES)
//! and read incrementally in bounded chunks.

mod dial_sync;
mod gossip;
mod watcher;
mod wire;

pub use self::dial_sync::{DialPeersSync, attach_instance_dial_sync};

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use anyhow::Context as _;
use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use self::dial_sync::DialSyncSlot;
use self::wire::{
    CODE_SYNC_BUSY, CODE_SYNC_DONE, CODE_SYNC_FAILED, SYNC_TOTAL_TIMEOUT, recv_bundle_stream,
    send_bundle_stream,
};
use crate::{
    BUNDLE_ALPN,
    bundle::{BundleStore, SignedBundle},
    dns::{DnsCatalog, DnsCatalogHandle},
    endpoint::{IrohEndpoint, PeerHint},
    guard::MeshGuard,
    policy::CompiledPolicy,
    registry::ConnectionRegistry,
};

const MAX_CONCURRENT_INCOMING_SYNCS: usize = 16;
const MAX_CONCURRENT_OUTBOUND_SYNCS: usize = 8;

/// Coordinates live bundle verification, serialized monotonic policy updates,
/// peer allowlist replacement, connection revocation, and `irohnet/bundle/1`
/// peer gossip.
#[derive(Debug)]
pub struct BundleRuntime {
    local_id: EndpointId,
    pub(super) iroh: IrohEndpoint,
    store: Arc<BundleStore>,
    guard: Arc<MeshGuard>,
    registry: Arc<ConnectionRegistry>,
    dns_catalog: Option<DnsCatalogHandle>,
    /// Serializes runtime application and stores the highest applied bundle serial
    /// so concurrent updates can never roll back allowlist, policy, or DNS state.
    applied_serial: Mutex<u64>,
    incoming_sem: Arc<Semaphore>,
    incoming_peers: Mutex<HashSet<EndpointId>>,
    pub(super) outbound_sem: Arc<Semaphore>,
    pub(super) outbound_peers: Mutex<HashSet<EndpointId>>,
    pub(super) peer_backoff: Mutex<HashMap<EndpointId, (u32, Instant)>>,
    pub(super) sibling_ids: HashSet<EndpointId>,
    pub(super) cohosted: Mutex<Vec<Weak<BundleRuntime>>>,
    dial_sync: DialSyncSlot,
    pub(super) cancel: CancellationToken,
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
        Self::with_siblings(
            local_id,
            iroh,
            store,
            guard,
            registry,
            dns_catalog,
            HashSet::new(),
        )
    }

    pub fn with_siblings(
        local_id: EndpointId,
        iroh: IrohEndpoint,
        store: Arc<BundleStore>,
        guard: Arc<MeshGuard>,
        registry: Arc<ConnectionRegistry>,
        dns_catalog: Option<DnsCatalogHandle>,
        sibling_ids: HashSet<EndpointId>,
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
            sibling_ids,
            cohosted: Mutex::new(Vec::new()),
            dial_sync: DialSyncSlot::default(),
            cancel: CancellationToken::new(),
        })
    }

    /// Registers a callback invoked on every verified bundle update with the
    /// policy-permitted data-plane peer set (excluding self and co-hosted siblings).
    pub fn set_dial_peers_sync(&self, sync: DialPeersSync) {
        self.dial_sync.set(sync);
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
        let applied = self.apply_latest_local_only()?;
        if applied {
            self.notify_cohosted_runtimes();
        }
        Ok(applied)
    }

    pub(super) fn apply_latest_local_only(&self) -> anyhow::Result<bool> {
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
            self.dial_sync.notify(&HashSet::new());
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
            .filter(|id| *id != self.local_id && !self.sibling_ids.contains(id))
            .collect();
        let dial_peers: HashSet<EndpointId> = compiled
            .policy_peers(self.local_id)
            .into_iter()
            .filter(|id| *id != self.local_id && !self.sibling_ids.contains(id))
            .collect();

        let peer_hints: Vec<PeerHint> = payload
            .devices
            .iter()
            .filter(|dev| {
                dev.endpoint_id != self.local_id && !self.sibling_ids.contains(&dev.endpoint_id)
            })
            .map(|dev| PeerHint {
                id: dev.endpoint_id,
                direct_addrs: dev.direct_addrs.clone(),
            })
            .collect();

        // Update allowlist BEFORE retaining connections so `ConnectionRegistry::register`
        // can never admit a revoked peer racing with `retain_allowed`.
        self.iroh.allowlist().replace(allowed.iter().copied());
        self.iroh.sync_peers_with_registry(
            &payload.relay_urls,
            &peer_hints,
            Some(self.registry.clone()),
        );
        self.dial_sync.notify(&dial_peers);
        self.guard.update_policy(compiled);
        if let Some(ref dns) = self.dns_catalog {
            dns.update(DnsCatalog::from_bundle(payload));
        }
        let revoked_conns = self.registry.retain_allowed(&dial_peers);

        tracing::info!(
            serial = bundle.serial(),
            members = payload.devices.len(),
            dial_peers = dial_peers.len(),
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
                conn.close(CODE_SYNC_FAILED, b"shutdown");
                return;
            }
            timed = tokio::time::timeout(SYNC_TOTAL_TIMEOUT, exchange) => timed,
        };

        let mut received_ok = false;
        match res {
            Ok((send_res, recv_res)) => {
                if let Err(err) = send_res {
                    tracing::debug!(remote = %remote.fmt_short(), %err, "failed sending bundle on incoming sync");
                }
                match recv_res {
                    Ok(peer_bytes) => {
                        received_ok = true;
                        self.ingest_peer_bundle_async(remote, peer_bytes).await;
                    }
                    Err(err) => {
                        tracing::debug!(remote = %remote.fmt_short(), %err, "failed reading bundle on incoming sync");
                    }
                }
            }
            Err(_) => {
                tracing::debug!(remote = %remote.fmt_short(), "timed out handling incoming bundle sync");
            }
        }
        if received_ok {
            conn.close(CODE_SYNC_DONE, b"bundle sync done");
        } else {
            conn.close(CODE_SYNC_FAILED, b"bundle sync failed");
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
