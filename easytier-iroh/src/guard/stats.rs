//! Guard decision types, lock-free atomic counters, and control-plane token buckets.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

/// Reason the mesh guard dropped a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardDropReason {
    MalformedHeader,
    NotAMember,
    ForbiddenFlags,
    DisallowedPacketType,
    ForwardedData,
    MalformedIp,
    FragmentedIp,
    UnsupportedIpProto,
    MalformedL4,
    AddressSpoof,
    LocalMulticastEgress,
    PolicyDenied,
    ControlRateLimited,
    BundleExpired,
}

/// Decision returned by [`MeshGuard`](super::MeshGuard) for a single packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardDecision {
    Allow,
    Deny(GuardDropReason),
}

/// Lock-free atomic counters for guard decisions.
#[derive(Debug, Default)]
pub struct GuardStats {
    pub allowed_control: AtomicU64,
    pub allowed_data: AtomicU64,
    pub malformed_header: AtomicU64,
    pub not_a_member: AtomicU64,
    pub forbidden_flags: AtomicU64,
    pub disallowed_packet_type: AtomicU64,
    pub forwarded_data: AtomicU64,
    pub malformed_ip: AtomicU64,
    pub fragmented_ip: AtomicU64,
    pub unsupported_ip_proto: AtomicU64,
    pub malformed_l4: AtomicU64,
    pub address_spoof: AtomicU64,
    pub local_multicast_egress: AtomicU64,
    pub policy_denied: AtomicU64,
    pub control_rate_limited: AtomicU64,
    pub bundle_expired: AtomicU64,
    pub dropped_ingress: AtomicU64,
    pub dropped_egress: AtomicU64,
}

impl GuardStats {
    pub(super) fn record_drop(&self, reason: GuardDropReason, is_egress: bool) {
        let counter = match reason {
            GuardDropReason::MalformedHeader => &self.malformed_header,
            GuardDropReason::NotAMember => &self.not_a_member,
            GuardDropReason::ForbiddenFlags => &self.forbidden_flags,
            GuardDropReason::DisallowedPacketType => &self.disallowed_packet_type,
            GuardDropReason::ForwardedData => &self.forwarded_data,
            GuardDropReason::MalformedIp => &self.malformed_ip,
            GuardDropReason::FragmentedIp => &self.fragmented_ip,
            GuardDropReason::UnsupportedIpProto => &self.unsupported_ip_proto,
            GuardDropReason::MalformedL4 => &self.malformed_l4,
            GuardDropReason::AddressSpoof => &self.address_spoof,
            GuardDropReason::LocalMulticastEgress => &self.local_multicast_egress,
            GuardDropReason::PolicyDenied => &self.policy_denied,
            GuardDropReason::ControlRateLimited => &self.control_rate_limited,
            GuardDropReason::BundleExpired => &self.bundle_expired,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if is_egress {
            self.dropped_egress.fetch_add(1, Ordering::Relaxed);
        } else {
            self.dropped_ingress.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn total_dropped(&self) -> u64 {
        self.malformed_header.load(Ordering::Relaxed)
            + self.not_a_member.load(Ordering::Relaxed)
            + self.forbidden_flags.load(Ordering::Relaxed)
            + self.disallowed_packet_type.load(Ordering::Relaxed)
            + self.forwarded_data.load(Ordering::Relaxed)
            + self.malformed_ip.load(Ordering::Relaxed)
            + self.fragmented_ip.load(Ordering::Relaxed)
            + self.unsupported_ip_proto.load(Ordering::Relaxed)
            + self.malformed_l4.load(Ordering::Relaxed)
            + self.address_spoof.load(Ordering::Relaxed)
            + self.local_multicast_egress.load(Ordering::Relaxed)
            + self.policy_denied.load(Ordering::Relaxed)
            + self.control_rate_limited.load(Ordering::Relaxed)
            + self.bundle_expired.load(Ordering::Relaxed)
    }
}

/// Per-peer token bucket limiting control-plane packet rate (`HandShake`/`Ping`/`Pong`/`Rpc*`)
/// so a compromised peer cannot flood EasyTier's internal control/RPC queues.
const CONTROL_RATE_PER_SEC: f64 = 40.0;
const CONTROL_BURST: f64 = 80.0;

#[derive(Debug, Clone, Copy)]
pub(super) struct ControlBucket {
    tokens: f64,
    last_refill: Instant,
}

impl ControlBucket {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            tokens: CONTROL_BURST,
            last_refill: now,
        }
    }

    pub(super) fn take(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * CONTROL_RATE_PER_SEC).min(CONTROL_BURST);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}
