//! Bounded stateful connection tracking for mesh reply traffic (design spec §3).
//!
//! When policy allows `A -> B:22` (and not `B -> A:*`), both nodes track the
//! active flow so return packets (`B:22 -> A:<ephemeral>`) pass the guard
//! without requiring permissive reverse rules. Entries expire by protocol TTL,
//! are fenced by policy serial, enforce per-peer quotas so one peer cannot
//! evict another peer's flows, and bound reply-only lifetime.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use iroh::EndpointId;

use crate::policy::IpProto;

/// Default maximum tracked flows per guard instance.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;

/// Default maximum tracked flows attributable to any single peer.
pub const DEFAULT_MAX_ENTRIES_PER_PEER: usize = 512;

/// Idle timeout for tracked TCP flows.
pub const TCP_TIMEOUT: Duration = Duration::from_secs(300);

/// Shortened timeout once a TCP FIN or RST has been observed.
pub const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle timeout for tracked UDP flows.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(60);

/// Idle timeout for tracked ICMP echo request/reply flows.
pub const ICMP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum duration responder-only packets can keep a flow alive after the last
/// initiator packet (prevents a compromised responder from holding a dead pinhole
/// open indefinitely while allowing live bidirectional TCP ACKs to refresh normally).
pub const MAX_REPLY_ONLY_EXTENSION: Duration = Duration::from_secs(60);

/// Which side initiated the policy-permitted flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowDirection {
    /// Local node initiated toward remote; replies arrive on ingress.
    Outbound,
    /// Remote node initiated toward local; replies leave on egress.
    Inbound,
}

/// Canonical 5-tuple + peer key identifying one tracked flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub peer: EndpointId,
    pub proto: IpProto,
    pub local_ip: Ipv4Addr,
    pub remote_ip: Ipv4Addr,
    /// Local TCP/UDP port, or ICMP Echo identifier.
    pub local_port: u16,
    /// Remote TCP/UDP port, or `0` for ICMP Echo.
    pub remote_port: u16,
    pub direction: FlowDirection,
}

#[derive(Debug, Clone, Copy)]
struct FlowState {
    expires_at: Instant,
    last_initiator_activity: Instant,
    closing: bool,
}

/// Bounded, expiring, policy-serial-fenced connection tracking table.
#[derive(Debug)]
pub struct Conntrack {
    max_entries: usize,
    max_entries_per_peer: usize,
    policy_serial: u64,
    entries: HashMap<FlowKey, FlowState>,
    peer_counts: HashMap<EndpointId, usize>,
}

impl Default for Conntrack {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRIES_PER_PEER)
    }
}

impl Conntrack {
    pub fn with_capacity(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self::with_limits(cap, cap)
    }

    pub fn with_limits(max_entries: usize, max_entries_per_peer: usize) -> Self {
        let max_entries = max_entries.max(1);
        let max_entries_per_peer = max_entries_per_peer.clamp(1, max_entries);
        Self {
            max_entries,
            max_entries_per_peer,
            policy_serial: 0,
            entries: HashMap::new(),
            peer_counts: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn peer_len(&self, peer: &EndpointId) -> usize {
        self.peer_counts.get(peer).copied().unwrap_or(0)
    }

    pub fn policy_serial(&self) -> u64 {
        self.policy_serial
    }

    /// Inserts or refreshes a flow permitted by policy (un-fenced convenience wrapper).
    pub fn record(&mut self, key: FlowKey, now: Instant) {
        let serial = self.policy_serial;
        self.record_for_serial(serial, key, now, false);
    }

    /// Inserts or refreshes a flow only if `serial >= self.policy_serial`.
    /// Returns `false` if fenced out by a newer policy update.
    pub fn record_for_serial(
        &mut self,
        serial: u64,
        key: FlowKey,
        now: Instant,
        is_closing: bool,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let ttl = if is_closing {
            TCP_CLOSING_TIMEOUT
        } else {
            timeout_for(key.proto)
        };
        let expires_at = now + ttl;

        if let Some(slot) = self.entries.get_mut(&key) {
            slot.last_initiator_activity = now;
            if is_closing {
                slot.closing = true;
                slot.expires_at = slot.expires_at.min(now + TCP_CLOSING_TIMEOUT);
            } else if !slot.closing {
                slot.expires_at = expires_at;
            }
            return true;
        }

        // Enforce per-peer quota first so one peer can never evict another peer's flows.
        let peer_count = self.peer_counts.get(&key.peer).copied().unwrap_or(0);
        if peer_count >= self.max_entries_per_peer {
            self.evict_expired_for_peer(&key.peer, now);
            let peer_count_after = self.peer_counts.get(&key.peer).copied().unwrap_or(0);
            if peer_count_after >= self.max_entries_per_peer {
                self.evict_oldest_for_peer(&key.peer);
            }
        }

        // Enforce global table bound.
        if self.entries.len() >= self.max_entries {
            self.evict_expired(now);
        }
        if self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, st)| st.expires_at)
                .map(|(k, _)| *k)
        {
            self.remove_key(&oldest_key);
        }

        self.entries.insert(
            key,
            FlowState {
                expires_at,
                last_initiator_activity: now,
                closing: is_closing,
            },
        );
        *self.peer_counts.entry(key.peer).or_insert(0) += 1;
        true
    }

    /// Refreshes an existing flow on initiator-direction traffic without creating a new entry.
    pub fn refresh_existing_initiator(
        &mut self,
        serial: u64,
        key: &FlowKey,
        now: Instant,
        is_closing: bool,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let Some(state) = self.entries.get_mut(key) else {
            return false;
        };
        if state.expires_at <= now {
            self.remove_key(key);
            return false;
        }
        state.last_initiator_activity = now;
        if is_closing {
            state.closing = true;
            state.expires_at = state.expires_at.min(now + TCP_CLOSING_TIMEOUT);
        } else if !state.closing {
            state.expires_at = now + timeout_for(key.proto);
        }
        true
    }

    /// Returns `true` (and refreshes TTL) if `key` matches a live tracked flow.
    pub fn check_and_refresh(&mut self, key: &FlowKey, now: Instant) -> bool {
        let serial = self.policy_serial;
        self.check_and_refresh_for_serial(serial, key, now, false)
    }

    /// Returns `true` if `key` matches a live tracked flow and `serial >= self.policy_serial`.
    pub fn check_and_refresh_for_serial(
        &mut self,
        serial: u64,
        key: &FlowKey,
        now: Instant,
        is_closing: bool,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let Some(state) = self.entries.get_mut(key) else {
            return false;
        };
        if state.expires_at <= now {
            self.remove_key(key);
            return false;
        }
        if is_closing {
            state.closing = true;
            state.expires_at = state.expires_at.min(now + TCP_CLOSING_TIMEOUT);
        } else if !state.closing {
            let max_reply_cap = state.last_initiator_activity
                + timeout_for(key.proto).max(MAX_REPLY_ONLY_EXTENSION);
            let desired = now + timeout_for(key.proto);
            state.expires_at = desired.min(max_reply_cap);
        }
        true
    }

    /// Removes all tracked flows associated with `peer` (for revocation).
    pub fn remove_peer(&mut self, peer: &EndpointId) {
        self.entries.retain(|key, _| &key.peer != peer);
        self.peer_counts.remove(peer);
    }

    /// Clears all tracked flows (called when a new signed bundle changes policy).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.peer_counts.clear();
    }

    /// Advances the policy serial fence and clears all tracked flows atomically.
    pub fn clear_for_serial(&mut self, new_serial: u64) {
        if new_serial > self.policy_serial {
            self.policy_serial = new_serial;
        }
        self.clear();
    }

    fn remove_key(&mut self, key: &FlowKey) {
        if self.entries.remove(key).is_some()
            && let Some(cnt) = self.peer_counts.get_mut(&key.peer)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.peer_counts.remove(&key.peer);
            }
        }
    }

    fn evict_expired(&mut self, now: Instant) {
        let expired: Vec<FlowKey> = self
            .entries
            .iter()
            .filter_map(|(k, st)| (st.expires_at <= now).then_some(*k))
            .collect();
        for key in expired {
            self.remove_key(&key);
        }
    }

    fn evict_expired_for_peer(&mut self, peer: &EndpointId, now: Instant) {
        let expired: Vec<FlowKey> = self
            .entries
            .iter()
            .filter_map(|(k, st)| (&k.peer == peer && st.expires_at <= now).then_some(*k))
            .collect();
        for key in expired {
            self.remove_key(&key);
        }
    }

    fn evict_oldest_for_peer(&mut self, peer: &EndpointId) {
        if let Some(oldest_key) = self
            .entries
            .iter()
            .filter(|(k, _)| &k.peer == peer)
            .min_by_key(|(_, st)| st.expires_at)
            .map(|(k, _)| *k)
        {
            self.remove_key(&oldest_key);
        }
    }
}

fn timeout_for(proto: IpProto) -> Duration {
    match proto {
        IpProto::Tcp => TCP_TIMEOUT,
        IpProto::Udp => UDP_TIMEOUT,
        IpProto::Icmp => ICMP_TIMEOUT,
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn sample_key(peer: EndpointId, local_port: u16, proto: IpProto) -> FlowKey {
        FlowKey {
            peer,
            proto,
            local_ip: "10.77.0.1".parse().unwrap(),
            remote_ip: "10.77.0.2".parse().unwrap(),
            local_port,
            remote_port: 22,
            direction: FlowDirection::Outbound,
        }
    }

    #[test]
    fn tracks_refreshes_and_expires_flows() {
        let peer = SecretKey::generate().public();
        let mut ct = Conntrack::with_capacity(8);
        let t0 = Instant::now();
        let key = sample_key(peer, 50000, IpProto::Udp);

        assert!(!ct.check_and_refresh(&key, t0));
        ct.record(key, t0);
        assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(30)));
        // Initiator refreshes at t0+35, extending cap to t0+95.
        assert!(ct.refresh_existing_initiator(0, &key, t0 + Duration::from_secs(35), false));
        assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(80)));
        // Expired after cap (t0+95).
        assert!(!ct.check_and_refresh(&key, t0 + Duration::from_secs(96)));
        assert!(ct.is_empty());
    }

    #[test]
    fn enforces_strict_capacity_bound_and_peer_removal() {
        let peer_a = SecretKey::generate().public();
        let peer_b = SecretKey::generate().public();
        let mut ct = Conntrack::with_capacity(2);
        let t0 = Instant::now();

        let k1 = sample_key(peer_a, 1001, IpProto::Tcp);
        let k2 = sample_key(peer_b, 1002, IpProto::Tcp);
        let k3 = sample_key(peer_b, 1003, IpProto::Tcp);

        ct.record(k1, t0);
        ct.record(k2, t0 + Duration::from_secs(1));
        assert_eq!(ct.len(), 2);

        // Inserting k3 must evict k1 (earliest expiry) and stay at capacity 2.
        ct.record(k3, t0 + Duration::from_secs(2));
        assert_eq!(ct.len(), 2);
        assert!(!ct.check_and_refresh(&k1, t0 + Duration::from_secs(3)));
        assert!(ct.check_and_refresh(&k2, t0 + Duration::from_secs(3)));
        assert!(ct.check_and_refresh(&k3, t0 + Duration::from_secs(3)));

        ct.remove_peer(&peer_b);
        assert!(ct.is_empty());
    }

    #[test]
    fn per_peer_quota_prevents_one_peer_from_evicting_another_and_fences_serial() {
        let peer_a = SecretKey::generate().public();
        let peer_b = SecretKey::generate().public();
        let mut ct = Conntrack::with_limits(8, 2);
        let t0 = Instant::now();

        let ka = sample_key(peer_a, 1001, IpProto::Udp);
        assert!(ct.record_for_serial(1, ka, t0, false));

        // Peer B floods 5 flows; its quota (2) evicts only Peer B's own oldest flows.
        for port in 2000..2005 {
            assert!(ct.record_for_serial(
                1,
                sample_key(peer_b, port, IpProto::Tcp),
                t0 + Duration::from_secs(u64::from(port - 1999)),
                false,
            ));
        }
        assert_eq!(ct.peer_len(&peer_b), 2);
        assert_eq!(ct.peer_len(&peer_a), 1);
        assert!(ct.check_and_refresh_for_serial(1, &ka, t0 + Duration::from_secs(10), false));

        // Advancing policy serial clears flows and rejects stale-serial insertions.
        ct.clear_for_serial(2);
        assert!(ct.is_empty());
        assert!(!ct.record_for_serial(1, ka, t0 + Duration::from_secs(11), false));
        assert!(ct.is_empty());
        assert!(ct.record_for_serial(2, ka, t0 + Duration::from_secs(11), false));
        assert_eq!(ct.len(), 1);
    }

    #[test]
    fn closing_tcp_flag_shortens_flow_ttl() {
        let peer = SecretKey::generate().public();
        let mut ct = Conntrack::with_capacity(8);
        let t0 = Instant::now();
        let key = sample_key(peer, 50000, IpProto::Tcp);

        assert!(ct.record_for_serial(1, key, t0, false));
        assert!(ct.check_and_refresh_for_serial(1, &key, t0 + Duration::from_secs(10), true));
        // Still alive 4s after FIN/RST, expired 6s after FIN/RST.
        assert!(ct.check_and_refresh_for_serial(1, &key, t0 + Duration::from_secs(14), false));
        assert!(!ct.check_and_refresh_for_serial(1, &key, t0 + Duration::from_secs(16), false));
    }
}
