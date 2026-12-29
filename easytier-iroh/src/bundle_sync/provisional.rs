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
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::{EndpointId, TransportAddr, endpoint::Connection};
use tokio::sync::Semaphore;

use super::{
    BundleRuntime,
    wire::{CODE_SYNC_DONE, recv_bundle_stream, send_bundle_stream},
};
use crate::{
    admission::CODE_PEER_NOT_ALLOWED,
    bundle::{ApplyOutcome, SignedBundle},
};

const MAX_CONCURRENT_PROVISIONAL_SYNCS: usize = 4;
const PROVISIONAL_SYNC_TIMEOUT: Duration = Duration::from_millis(1500);
const PROVISIONAL_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_COOLDOWN_ENTRIES: usize = 256;
const MAX_IP_BUCKET_ENTRIES: usize = 256;
const RATE_REFILL_PER_SEC: f64 = 8.0;
const RATE_MAX_BURST: f64 = 16.0;
const PER_IP_RATE_REFILL_PER_SEC: f64 = 2.0;
const PER_IP_RATE_MAX_BURST: f64 = 6.0;
const UNIFORM_PROVISIONAL_REJECT_REASON: &[u8] = b"peer not allowed";

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    max_burst: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(now: Instant) -> Self {
        Self::with_rates(now, RATE_MAX_BURST, RATE_REFILL_PER_SEC)
    }

    fn with_rates(now: Instant, max_burst: f64, refill_per_sec: f64) -> Self {
        Self {
            tokens: max_burst,
            max_burst,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.max_burst);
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
    ip_buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
    cooldowns: Mutex<HashMap<EndpointId, Instant>>,
}

impl Default for ProvisionalGate {
    fn default() -> Self {
        Self {
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PROVISIONAL_SYNCS)),
            in_flight: Mutex::new(HashSet::new()),
            rate_bucket: Mutex::new(TokenBucket::new(Instant::now())),
            ip_buckets: Mutex::new(HashMap::new()),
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
    /// Enforces cooldown -> in-flight dedup -> semaphore -> per-IP rate -> global rate
    /// so repeat probes or saturated slots never burn global tokens.
    fn check_and_reserve(
        &self,
        remote: EndpointId,
        remote_ip: Option<IpAddr>,
        now: Instant,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, ReserveReject> {
        {
            let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&until) = map.get(&remote) {
                if now < until {
                    return Err(ReserveReject::Cooldown);
                }
                map.remove(&remote);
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
        let Ok(permit) = self.sem.clone().try_acquire_owned() else {
            self.release(&remote);
            return Err(ReserveReject::Busy);
        };
        if let Some(ip) = remote_ip
            && !self.take_ip_token(ip, now)
        {
            self.release(&remote);
            return Err(ReserveReject::Busy);
        }
        let rate_ok = self
            .rate_bucket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take(now);
        if !rate_ok {
            self.release(&remote);
            return Err(ReserveReject::Busy);
        }
        Ok(permit)
    }

    fn take_ip_token(&self, ip: IpAddr, now: Instant) -> bool {
        let mut map = self.ip_buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_IP_BUCKET_ENTRIES && !map.contains_key(&ip) {
            map.retain(|_, b| now.saturating_duration_since(b.last_refill) < PROVISIONAL_COOLDOWN);
            if map.len() >= MAX_IP_BUCKET_ENTRIES
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(&k, _)| k)
            {
                map.remove(&oldest);
            }
        }
        map.entry(ip)
            .or_insert_with(|| {
                TokenBucket::with_rates(now, PER_IP_RATE_MAX_BURST, PER_IP_RATE_REFILL_PER_SEC)
            })
            .take(now)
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
            conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
            return;
        }
        let remote_ip = remote_ip_of(&conn);
        let now = Instant::now();
        let _permit = match self.provisional.check_and_reserve(remote, remote_ip, now) {
            Ok(permit) => permit,
            Err(ReserveReject::Cooldown) | Err(ReserveReject::Busy) => {
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
                return;
            }
        };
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

        // Zero information leak: read and verify the caller's signed bundle BEFORE
        // sending anything or admitting the peer. All rejections use a uniform close code/reason.
        let recv_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
                return;
            }
            timed = tokio::time::timeout(PROVISIONAL_SYNC_TIMEOUT, recv_bundle_stream(&conn)) => timed,
        };
        let peer_bytes = match recv_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                tracing::debug!(remote = %remote.fmt_short(), err = %clean, "provisional peer failed to send signed bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
                return;
            }
            Err(_) => {
                tracing::debug!(remote = %remote.fmt_short(), "timed out waiting for provisional signed bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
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
                    conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
                }
            },
            Ok(ProvisionalOutcome::Rejected(reason)) => {
                tracing::warn!(remote = %remote.fmt_short(), reason, "rejected provisional peer bundle");
                self.provisional.record_failure(remote, Instant::now());
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
            }
            Err(err) => {
                tracing::error!(remote = %remote.fmt_short(), %err, "provisional verify task panicked");
                conn.close(CODE_PEER_NOT_ALLOWED, UNIFORM_PROVISIONAL_REJECT_REASON);
            }
        }
    }
}

fn remote_ip_of(conn: &Connection) -> Option<IpAddr> {
    conn.paths().iter().find_map(|p| match p.remote_addr() {
        TransportAddr::Ip(sock) => Some(sock.ip()),
        _ => None,
    })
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
        Ok(ApplyOutcome::AlreadyCurrent { .. })
        | Ok(ApplyOutcome::RejectedEquivocation { .. })
        | Ok(ApplyOutcome::RejectedRollback { .. }) => {
            ProvisionalOutcome::Rejected("bundle serial is not newer")
        }
        Err(_) => ProvisionalOutcome::Rejected("bundle store rejected offered bundle"),
    }
}

#[cfg(test)]
#[path = "provisional_tests.rs"]
mod tests;
