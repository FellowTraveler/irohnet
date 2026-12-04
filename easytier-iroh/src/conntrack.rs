//! Bounded stateful connection tracking for mesh reply traffic (design spec §3).
//!
//! When policy allows `A -> B:22` (and not `B -> A:*`), both nodes track the
//! active flow so return packets (`B:22 -> A:<ephemeral>`) pass the guard
//! without requiring permissive reverse rules. Entries expire by protocol TTL
//! and the table is strictly bounded in size to prevent memory exhaustion.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use iroh::EndpointId;

use crate::policy::IpProto;

/// Default maximum tracked flows per guard instance.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;

/// Idle timeout for tracked TCP flows.
pub const TCP_TIMEOUT: Duration = Duration::from_secs(300);

/// Idle timeout for tracked UDP flows.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(60);

/// Idle timeout for tracked ICMP echo request/reply flows.
pub const ICMP_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Bounded, expiring connection tracking table.
#[derive(Debug)]
pub struct Conntrack {
    max_entries: usize,
    entries: HashMap<FlowKey, Instant>,
}

impl Default for Conntrack {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_ENTRIES)
    }
}

impl Conntrack {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or refreshes a flow permitted by policy.
    pub fn record(&mut self, key: FlowKey, now: Instant) {
        let expires_at = now + timeout_for(key.proto);
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = expires_at;
            return;
        }
        if self.entries.len() >= self.max_entries {
            self.evict_expired(now);
        }
        if self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, exp)| *exp)
                .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, expires_at);
    }

    /// Returns `true` (and refreshes TTL) if `key` matches a live tracked flow.
    pub fn check_and_refresh(&mut self, key: &FlowKey, now: Instant) -> bool {
        let Some(expires_at) = self.entries.get_mut(key) else {
            return false;
        };
        if *expires_at <= now {
            self.entries.remove(key);
            return false;
        }
        *expires_at = now + timeout_for(key.proto);
        true
    }

    /// Removes all tracked flows associated with `peer` (for revocation).
    pub fn remove_peer(&mut self, peer: &EndpointId) {
        self.entries.retain(|key, _| &key.peer != peer);
    }

    /// Clears all tracked flows (called when a new signed bundle changes policy).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn evict_expired(&mut self, now: Instant) {
        self.entries.retain(|_, exp| *exp > now);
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
        // Refreshed at t0+30, so still alive at t0+80 (30 + 60 = 90).
        assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(80)));
        // Expired after 60s of idle time (t0+80 + 61s).
        assert!(!ct.check_and_refresh(&key, t0 + Duration::from_secs(141)));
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
}
