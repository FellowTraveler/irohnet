//! Hardened provisional `irohnet/bundle/1` self-introduction for newly enrolled
//! devices whose `EndpointId` is not yet in this node's local allowlist.
//!
//! Security properties:
//! - Isolated concurrency budget (`MAX_CONCURRENT_PROVISIONAL_SYNCS = 4`) so
//!   unauthenticated floods can never starve existing mesh members.
//! - Tight read timeout (`3s`), global token-bucket rate limit, and bounded
//!   per-`EndpointId` negative cooldown (`60s`) on failed attempts.
//! - Zero information leak: sends NO bundle bytes to the unlisted caller before
//!   verifying (1) valid Ed25519 signature under `admin_pubkey`, (2) strictly
//!   newer serial (`offered.serial() > current.serial()`), and (3) `remote` is
//!   explicitly enrolled in the offered bundle.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::Semaphore;

use super::{
    BundleRuntime,
    wire::{CODE_SYNC_BUSY, CODE_SYNC_DONE, recv_bundle_stream, send_bundle_stream},
};
use crate::{
    admission::CODE_PEER_NOT_ALLOWED,
    bundle::{ApplyOutcome, SignedBundle},
};

const MAX_CONCURRENT_PROVISIONAL_SYNCS: usize = 4;
const PROVISIONAL_SYNC_TIMEOUT: Duration = Duration::from_secs(3);
const PROVISIONAL_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_COOLDOWN_ENTRIES: usize = 256;
const RATE_REFILL_PER_SEC: f64 = 8.0;
const RATE_MAX_BURST: f64 = 16.0;

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: RATE_MAX_BURST,
            last_refill: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * RATE_REFILL_PER_SEC).min(RATE_MAX_BURST);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
pub(super) struct ProvisionalGate {
    sem: Arc<Semaphore>,
    in_flight: Mutex<HashSet<EndpointId>>,
    rate_bucket: Mutex<TokenBucket>,
    cooldowns: Mutex<HashMap<EndpointId, Instant>>,
}

impl Default for ProvisionalGate {
    fn default() -> Self {
        Self {
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PROVISIONAL_SYNCS)),
            in_flight: Mutex::new(HashSet::new()),
            rate_bucket: Mutex::new(TokenBucket::new(Instant::now())),
            cooldowns: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveReject {
    Cooldown,
    Busy,
}

impl ProvisionalGate {
    fn check_and_reserve(&self, remote: EndpointId, now: Instant) -> Result<(), ReserveReject> {
        {
            let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&until) = map.get(&remote) {
                if now < until {
                    return Err(ReserveReject::Cooldown);
                }
                map.remove(&remote);
            }
        }
        {
            let mut bucket = self.rate_bucket.lock().unwrap_or_else(|e| e.into_inner());
            if !bucket.take(now) {
                return Err(ReserveReject::Busy);
            }
        }
        let inserted = self
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(remote);
        if !inserted {
            return Err(ReserveReject::Busy);
        }
        Ok(())
    }

    fn release(&self, remote: &EndpointId) {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(remote);
    }

    fn record_failure(&self, remote: EndpointId, now: Instant) {
        let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, until| *until > now);
        if map.len() >= MAX_COOLDOWN_ENTRIES
            && !map.contains_key(&remote)
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(&id, _)| id)
        {
            map.remove(&oldest);
        }
        map.insert(remote, now + PROVISIONAL_COOLDOWN);
    }

    #[cfg(test)]
    fn is_in_cooldown(&self, remote: &EndpointId, now: Instant) -> bool {
        self.cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(remote)
            .is_some_and(|&until| now < until)
    }
}

enum ProvisionalOutcome {
    Accepted(u64),
    Rejected(&'static str),
}

impl BundleRuntime {
    pub(super) async fn handle_provisional_incoming(self: Arc<Self>, conn: Connection) {
        let remote = conn.remote_id();
        if self.cancel.is_cancelled() || !self.iroh.allowlist().allows_provisional_bundle() {
            conn.close(CODE_PEER_NOT_ALLOWED, b"peer not allowed");
            return;
        }
        let now = Instant::now();
        match self.provisional.check_and_reserve(remote, now) {
            Ok(()) => {}
            Err(ReserveReject::Cooldown) => {
                conn.close(CODE_PEER_NOT_ALLOWED, b"provisional peer in cooldown");
                return;
            }
            Err(ReserveReject::Busy) => {
                conn.close(CODE_SYNC_BUSY, b"provisional sync busy");
                return;
            }
        }
        struct ProvisionalGuard {
            rt: Arc<BundleRuntime>,
            remote: EndpointId,
        }
        impl Drop for ProvisionalGuard {
            fn drop(&mut self) {
                self.rt.provisional.release(&self.remote);
            }
        }
        let _guard = ProvisionalGuard {
            rt: self.clone(),
            remote,
        };

        let Ok(_permit) = self.provisional.sem.clone().try_acquire_owned() else {
            conn.close(CODE_SYNC_BUSY, b"provisional sync busy");
            return;
        };

        // Zero information leak: read and verify the caller's signed bundle BEFORE
        // sending anything or admitting the peer.
        let recv_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                conn.close(CODE_SYNC_BUSY, b"shutting down");
                return;
            }
            timed = tokio::time::timeout(PROVISIONAL_SYNC_TIMEOUT, recv_bundle_stream(&conn)) => timed,
        };
        let peer_bytes = match recv_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                tracing::debug!(remote = %remote.fmt_short(), %err, "provisional peer failed to send signed bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, b"invalid provisional bundle");
                return;
            }
            Err(_) => {
                tracing::debug!(remote = %remote.fmt_short(), "timed out waiting for provisional signed bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, b"provisional bundle timeout");
                return;
            }
        };

        let store = self.store.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            verify_and_apply_provisional(&store, remote, &peer_bytes)
        })
        .await;

        match outcome {
            Ok(ProvisionalOutcome::Accepted(serial)) => match self.apply_latest_from_store() {
                Ok(applied) => {
                    tracing::info!(
                        remote = %remote.fmt_short(),
                        serial,
                        applied,
                        "admitted newly enrolled peer via provisional signed bundle"
                    );
                    let reply = self.store.current();
                    let _ = tokio::time::timeout(
                        PROVISIONAL_SYNC_TIMEOUT,
                        send_bundle_stream(&conn, reply.raw_bytes()),
                    )
                    .await;
                    conn.close(CODE_SYNC_DONE, b"provisional bundle accepted");
                    if applied {
                        self.spawn_gossip_to_peers();
                    }
                }
                Err(err) => {
                    tracing::error!(remote = %remote.fmt_short(), serial, %err, "failed to apply verified provisional bundle");
                    conn.close(CODE_SYNC_BUSY, b"failed to apply bundle");
                }
            },
            Ok(ProvisionalOutcome::Rejected(reason)) => {
                tracing::warn!(remote = %remote.fmt_short(), reason, "rejected provisional peer bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, reason.as_bytes());
            }
            Err(err) => {
                tracing::error!(remote = %remote.fmt_short(), %err, "provisional verify task panicked");
                conn.close(CODE_SYNC_BUSY, b"internal error");
            }
        }
    }
}

fn verify_and_apply_provisional(
    store: &crate::bundle::BundleStore,
    remote: EndpointId,
    peer_bytes: &[u8],
) -> ProvisionalOutcome {
    let admin_pubkey = store.admin_pubkey();
    let Ok(candidate) = SignedBundle::verify_bytes(peer_bytes, &admin_pubkey) else {
        return ProvisionalOutcome::Rejected("invalid admin signature");
    };
    let current_serial = store.current().serial();
    if candidate.serial() <= current_serial {
        return ProvisionalOutcome::Rejected("bundle serial is not newer");
    }
    if candidate.payload().device_by_id(&remote).is_none() {
        return ProvisionalOutcome::Rejected("peer not enrolled in offered bundle");
    }
    match store.apply_network_bundle(peer_bytes) {
        Ok(ApplyOutcome::Applied(b)) => ProvisionalOutcome::Accepted(b.serial()),
        Ok(ApplyOutcome::AlreadyCurrent { .. }) | Ok(ApplyOutcome::RejectedRollback { .. }) => {
            ProvisionalOutcome::Rejected("bundle serial is not newer")
        }
        Err(_) => ProvisionalOutcome::Rejected("bundle store rejected offered bundle"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn provisional_gate_enforces_in_flight_dedup_and_cooldown_expiry() {
        let gate = ProvisionalGate::default();
        let peer = SecretKey::generate().public();
        let t0 = Instant::now();

        assert_eq!(gate.check_and_reserve(peer, t0), Ok(()));
        assert_eq!(gate.check_and_reserve(peer, t0), Err(ReserveReject::Busy));
        gate.release(&peer);

        gate.record_failure(peer, t0);
        assert!(gate.is_in_cooldown(&peer, t0 + Duration::from_secs(1)));
        assert_eq!(
            gate.check_and_reserve(peer, t0 + Duration::from_secs(10)),
            Err(ReserveReject::Cooldown)
        );

        let after = t0 + PROVISIONAL_COOLDOWN + Duration::from_secs(1);
        assert!(!gate.is_in_cooldown(&peer, after));
        assert_eq!(gate.check_and_reserve(peer, after), Ok(()));
        gate.release(&peer);
    }

    #[test]
    fn provisional_gate_bounds_cooldown_map_and_rate_limits_bursts() {
        let gate = ProvisionalGate::default();
        let t0 = Instant::now();

        for i in 0..(MAX_COOLDOWN_ENTRIES + 32) {
            let peer = SecretKey::generate().public();
            gate.record_failure(peer, t0 + Duration::from_millis(i as u64));
        }
        assert!(
            gate.cooldowns.lock().unwrap().len() <= MAX_COOLDOWN_ENTRIES,
            "cooldown map exceeded hard bound"
        );

        let mut bucket = TokenBucket::new(t0);
        for _ in 0..(RATE_MAX_BURST as usize) {
            assert!(bucket.take(t0));
        }
        assert!(
            !bucket.take(t0),
            "burst above RATE_MAX_BURST must be rejected"
        );
        assert!(
            bucket.take(t0 + Duration::from_secs(1)),
            "bucket should refill after 1 second"
        );
    }
}
