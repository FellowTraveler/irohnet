//! Per-peer sharded flow table, timeouts, and TCP close-state transitions.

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
    pub(super) fn from_bool(is_closing: bool) -> Self {
        if is_closing { Self::Rst } else { Self::Open }
    }

    pub(super) fn timeout(self) -> Option<Duration> {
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
pub(super) struct FlowState {
    pub(super) expires_at: Instant,
    pub(super) last_initiator_activity: Instant,
    pub(super) close_state: TcpCloseState,
    pub(super) generation: u64,
}

#[derive(Debug, Default)]
pub(super) struct PeerTable {
    pub(super) entries: HashMap<FlowKey, FlowState>,
    order: VecDeque<(FlowKey, u64)>,
}

impl PeerTable {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn pop_oldest_live(&mut self) -> Option<FlowKey> {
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

    pub(super) fn prune_expired_head(&mut self, now: Instant) -> usize {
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

    pub(super) fn push_order(&mut self, key: FlowKey, generation: u64) {
        self.order.push_back((key, generation));
        // Compact stale queue entries if tombstones ever exceed 4x live entries.
        if self.order.len() > self.entries.len().saturating_mul(4).max(64) {
            self.order
                .retain(|(k, g)| self.entries.get(k).is_some_and(|st| st.generation == *g));
        }
    }
}

pub(super) fn apply_close_transition(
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

pub(super) fn timeout_for(proto: IpProto) -> Duration {
    match proto {
        IpProto::Tcp => TCP_TIMEOUT,
        IpProto::Udp => UDP_TIMEOUT,
        IpProto::Icmp => ICMP_TIMEOUT,
    }
}
