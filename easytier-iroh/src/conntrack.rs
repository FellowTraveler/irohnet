//! Bounded stateful connection tracking for mesh reply traffic (design spec §3).
//!
//! When policy allows `A -> B:22` (and not `B -> A:*`), both nodes track the
//! active flow so return packets (`B:22 -> A:<ephemeral>`) pass the guard
//! without requiring permissive reverse rules. Entries expire by protocol TTL,
//! are fenced by policy serial, shard per peer for O(1) amortized quota
//! eviction without scanning other peers' flows, and bound reply-only lifetime.

use std::{
    collections::{HashMap, VecDeque},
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

/// Half-close timeout after a single TCP `FIN` is observed.
pub const TCP_FIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Shortened timeout once a TCP `RST` (or closing signal) has been observed.
pub const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(5);

/// Idle timeout for tracked UDP flows.
pub const UDP_TIMEOUT: Duration = Duration::from_secs(60);

/// Idle timeout for tracked ICMP echo request/reply flows.
pub const ICMP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum duration responder-only packets can extend a flow past the last
/// initiator packet (capped by each protocol's native timeout so ICMP is never
/// extended past `ICMP_TIMEOUT`).
pub const MAX_REPLY_ONLY_EXTENSION: Duration = Duration::from_secs(60);

/// How a TCP packet affects flow closing state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpCloseState {
    Open,
    Fin,
    Rst,
}

impl TcpCloseState {
    fn from_bool(is_closing: bool) -> Self {
        if is_closing { Self::Rst } else { Self::Open }
    }

    fn timeout(self) -> Option<Duration> {
        match self {
            Self::Open => None,
            Self::Fin => Some(TCP_FIN_TIMEOUT),
            Self::Rst => Some(TCP_CLOSING_TIMEOUT),
        }
    }
}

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
    close_state: TcpCloseState,
    generation: u64,
}

#[derive(Debug, Default)]
struct PeerTable {
    entries: HashMap<FlowKey, FlowState>,
    order: VecDeque<(FlowKey, u64)>,
}

impl PeerTable {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn pop_oldest_live(&mut self) -> Option<FlowKey> {
        while let Some((key, epoch)) = self.order.pop_front() {
            if self
                .entries
                .get(&key)
                .is_some_and(|st| st.generation == epoch)
            {
                self.entries.remove(&key);
                return Some(key);
            }
        }
        if let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(_, st)| st.expires_at)
            .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest);
            return Some(oldest);
        }
        None
    }

    fn prune_expired_head(&mut self, now: Instant) -> usize {
        let mut removed = 0usize;
        while let Some(&(key, epoch)) = self.order.front() {
            match self.entries.get(&key) {
                Some(st) if st.generation == epoch && st.expires_at <= now => {
                    self.order.pop_front();
                    self.entries.remove(&key);
                    removed += 1;
                }
                Some(st) if st.generation != epoch => {
                    self.order.pop_front();
                }
                None => {
                    self.order.pop_front();
                }
                Some(_) => break,
            }
        }
        removed
    }

    fn push_order(&mut self, key: FlowKey, generation: u64) {
        self.order.push_back((key, generation));
        // Compact stale queue entries if tombstones ever exceed 4x live entries.
        if self.order.len() > self.entries.len().saturating_mul(4).max(64) {
            self.order
                .retain(|(k, g)| self.entries.get(k).is_some_and(|st| st.generation == *g));
        }
    }
}

/// Bounded, expiring, policy-serial-fenced, per-peer-sharded connection tracker.
#[derive(Debug)]
pub struct Conntrack {
    max_entries: usize,
    max_entries_per_peer: usize,
    policy_serial: u64,
    total_entries: usize,
    next_gen: u64,
    peers: HashMap<EndpointId, PeerTable>,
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
            total_entries: 0,
            next_gen: 1,
            peers: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.total_entries
    }

    pub fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    pub fn peer_len(&self, peer: &EndpointId) -> usize {
        self.peers.get(peer).map_or(0, PeerTable::len)
    }

    pub fn policy_serial(&self) -> u64 {
        self.policy_serial
    }

    /// Inserts or refreshes a flow permitted by policy (un-fenced convenience wrapper).
    pub fn record(&mut self, key: FlowKey, now: Instant) {
        let serial = self.policy_serial;
        self.record_for_serial_detailed(serial, key, now, false, TcpCloseState::Open);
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
        self.record_for_serial_detailed(
            serial,
            key,
            now,
            false,
            TcpCloseState::from_bool(is_closing),
        )
    }

    /// Detailed flow insertion/refresh handling pure TCP `SYN` 5-tuple reuse and
    /// separate `FIN` (half-close) vs `RST` timeouts.
    pub fn record_for_serial_detailed(
        &mut self,
        serial: u64,
        key: FlowKey,
        now: Instant,
        is_pure_syn: bool,
        close_state: TcpCloseState,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let ttl = close_state
            .timeout()
            .unwrap_or_else(|| timeout_for(key.proto));
        let expires_at = now + ttl;
        let epoch = self.alloc_gen();

        if let Some(table) = self.peers.get_mut(&key.peer)
            && let Some(slot) = table.entries.get_mut(&key)
        {
            if slot.expires_at <= now || is_pure_syn {
                // Expired slot or fresh TCP SYN reusing a 5-tuple: reset completely.
                slot.last_initiator_activity = now;
                slot.close_state = close_state;
                slot.expires_at = expires_at;
                slot.generation = epoch;
                table.push_order(key, epoch);
                return true;
            }
            slot.last_initiator_activity = now;
            apply_close_transition(slot, close_state, now, expires_at);
            slot.generation = epoch;
            table.push_order(key, epoch);
            return true;
        }

        // Enforce per-peer quota in O(1) amortized time without scanning other peers.
        if let Some(table) = self.peers.get_mut(&key.peer)
            && table.len() >= self.max_entries_per_peer
        {
            let pruned = table.prune_expired_head(now);
            self.total_entries = self.total_entries.saturating_sub(pruned);
            if table.len() >= self.max_entries_per_peer && table.pop_oldest_live().is_some() {
                self.total_entries = self.total_entries.saturating_sub(1);
            }
        }

        // Enforce global table bound.
        if self.total_entries >= self.max_entries {
            self.evict_expired(now);
        }
        if self.total_entries >= self.max_entries {
            self.evict_global_oldest();
        }

        let table = self.peers.entry(key.peer).or_default();
        table.entries.insert(
            key,
            FlowState {
                expires_at,
                last_initiator_activity: now,
                close_state,
                generation: epoch,
            },
        );
        table.push_order(key, epoch);
        self.total_entries += 1;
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
        self.refresh_existing_initiator_detailed(
            serial,
            key,
            now,
            TcpCloseState::from_bool(is_closing),
        )
    }

    /// Refreshes an existing initiator flow with explicit `TcpCloseState`.
    pub fn refresh_existing_initiator_detailed(
        &mut self,
        serial: u64,
        key: &FlowKey,
        now: Instant,
        close_state: TcpCloseState,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let epoch = self.alloc_gen();
        let Some(table) = self.peers.get_mut(&key.peer) else {
            return false;
        };
        let Some(state) = table.entries.get_mut(key) else {
            return false;
        };
        if state.expires_at <= now {
            table.entries.remove(key);
            self.total_entries = self.total_entries.saturating_sub(1);
            if table.entries.is_empty() {
                self.peers.remove(&key.peer);
            }
            return false;
        }
        state.last_initiator_activity = now;
        apply_close_transition(state, close_state, now, now + timeout_for(key.proto));
        state.generation = epoch;
        table.push_order(*key, epoch);
        true
    }

    /// Returns `true` (and refreshes TTL) if `key` matches a live tracked flow.
    pub fn check_and_refresh(&mut self, key: &FlowKey, now: Instant) -> bool {
        let serial = self.policy_serial;
        self.check_and_refresh_for_serial_detailed(serial, key, now, TcpCloseState::Open)
    }

    /// Returns `true` if `key` matches a live tracked flow and `serial >= self.policy_serial`.
    pub fn check_and_refresh_for_serial(
        &mut self,
        serial: u64,
        key: &FlowKey,
        now: Instant,
        is_closing: bool,
    ) -> bool {
        self.check_and_refresh_for_serial_detailed(
            serial,
            key,
            now,
            TcpCloseState::from_bool(is_closing),
        )
    }

    /// Detailed reply check separating `FIN` half-close from `RST` teardown and
    /// bounding responder-only lifetime cleanly per protocol.
    pub fn check_and_refresh_for_serial_detailed(
        &mut self,
        serial: u64,
        key: &FlowKey,
        now: Instant,
        close_state: TcpCloseState,
    ) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        let Some(table) = self.peers.get_mut(&key.peer) else {
            return false;
        };
        let Some(state) = table.entries.get_mut(key) else {
            return false;
        };
        if state.expires_at <= now {
            table.entries.remove(key);
            self.total_entries = self.total_entries.saturating_sub(1);
            if table.entries.is_empty() {
                self.peers.remove(&key.peer);
            }
            return false;
        }
        match close_state {
            TcpCloseState::Rst => {
                state.close_state = TcpCloseState::Rst;
                state.expires_at = state.expires_at.min(now + TCP_CLOSING_TIMEOUT);
            }
            TcpCloseState::Fin => {
                if state.close_state == TcpCloseState::Open {
                    state.close_state = TcpCloseState::Fin;
                    state.expires_at = state.expires_at.min(now + TCP_FIN_TIMEOUT);
                }
            }
            TcpCloseState::Open => {
                if state.close_state == TcpCloseState::Open {
                    // Responder traffic may keep a flow alive up to the protocol's
                    // idle timeout (bounded by MAX_REPLY_ONLY_EXTENSION past the
                    // protocol timeout on TCP, never exceeding ICMP_TIMEOUT on ICMP).
                    let proto_ttl = timeout_for(key.proto);
                    let cap_window = if key.proto == IpProto::Tcp {
                        proto_ttl + MAX_REPLY_ONLY_EXTENSION
                    } else {
                        proto_ttl.min(MAX_REPLY_ONLY_EXTENSION)
                    };
                    let max_reply_cap = state.last_initiator_activity + cap_window;
                    let desired =
                        (now + proto_ttl.min(MAX_REPLY_ONLY_EXTENSION)).min(max_reply_cap);
                    state.expires_at = state.expires_at.max(desired).min(max_reply_cap);
                }
            }
        }
        true
    }

    /// Read-only lookup checking whether `key` is currently live (used for PMTUD ICMP).
    pub fn contains_live(&self, serial: u64, key: &FlowKey, now: Instant) -> bool {
        if serial < self.policy_serial {
            return false;
        }
        self.peers
            .get(&key.peer)
            .and_then(|table| table.entries.get(key))
            .is_some_and(|st| st.expires_at > now)
    }

    /// Removes all tracked flows associated with `peer` (for revocation).
    pub fn remove_peer(&mut self, peer: &EndpointId) {
        if let Some(removed) = self.peers.remove(peer) {
            self.total_entries = self.total_entries.saturating_sub(removed.len());
        }
    }

    /// Clears all tracked flows (called on policy updates).
    pub fn clear(&mut self) {
        self.peers.clear();
        self.total_entries = 0;
    }

    /// Advances the policy-serial fence and clears all tracked flows so concurrent
    /// packets evaluated against an older policy snapshot cannot repopulate conntrack.
    pub fn clear_for_serial(&mut self, next_serial: u64) {
        if next_serial > self.policy_serial {
            self.policy_serial = next_serial;
        }
        self.clear();
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        g
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.peers.retain(|_, table| {
            let before = table.entries.len();
            table.entries.retain(|_, st| st.expires_at > now);
            removed += before - table.entries.len();
            !table.entries.is_empty()
        });
        self.total_entries = self.total_entries.saturating_sub(removed);
    }

    fn evict_global_oldest(&mut self) {
        let oldest = self
            .peers
            .iter()
            .filter_map(|(&peer, table)| {
                table
                    .entries
                    .iter()
                    .min_by_key(|(_, st)| st.expires_at)
                    .map(|(&k, st)| (peer, k, st.expires_at))
            })
            .min_by_key(|(_, _, exp)| *exp);
        if let Some((peer, key, _)) = oldest
            && let Some(table) = self.peers.get_mut(&peer)
            && table.entries.remove(&key).is_some()
        {
            self.total_entries = self.total_entries.saturating_sub(1);
            if table.entries.is_empty() {
                self.peers.remove(&peer);
            }
        }
    }
}

fn apply_close_transition(
    slot: &mut FlowState,
    close_state: TcpCloseState,
    now: Instant,
    open_expires_at: Instant,
) {
    match close_state {
        TcpCloseState::Rst => {
            slot.close_state = TcpCloseState::Rst;
            slot.expires_at = slot.expires_at.min(now + TCP_CLOSING_TIMEOUT);
        }
        TcpCloseState::Fin => {
            if slot.close_state == TcpCloseState::Open {
                slot.close_state = TcpCloseState::Fin;
                slot.expires_at = slot.expires_at.min(now + TCP_FIN_TIMEOUT);
            }
        }
        TcpCloseState::Open => {
            if slot.close_state == TcpCloseState::Open {
                slot.expires_at = open_expires_at;
            }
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
#[path = "conntrack_tests.rs"]
mod tests;
