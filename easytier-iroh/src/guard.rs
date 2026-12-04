//! Fail-closed per-tunnel mesh guard (design decisions D3, D4, D5).
//!
//! Runs inside [`IrohTunnel`](crate::tunnel::IrohTunnel) on both ingress and
//! egress where both the cryptographically proven remote [`EndpointId`] and
//! the plaintext EasyTier [`ZCPacket`] are available. Every parse error,
//! unknown packet type, forbidden flag, fragmented IP packet, spoofed address,
//! or policy miss fails closed (drop + atomic counter).

use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use arc_swap::ArcSwap;
use easytier_core::packet::{PacketType, ZCPacket};
use iroh::EndpointId;

use crate::{
    conntrack::{Conntrack, FlowDirection, FlowKey},
    policy::{CompiledPolicy, IpProto},
};

pub use crate::packet_parse::{ParsedIpv4, ParsedL4, parse_ipv4_packet};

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
    PolicyDenied,
}

/// Decision returned by [`MeshGuard`] for a single packet.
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
    pub policy_denied: AtomicU64,
}

impl GuardStats {
    fn record_drop(&self, reason: GuardDropReason) {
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
            GuardDropReason::PolicyDenied => &self.policy_denied,
        };
        counter.fetch_add(1, Ordering::Relaxed);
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
            + self.policy_denied.load(Ordering::Relaxed)
    }
}

/// Shared, dynamically updatable mesh guard installed on every [`IrohTunnel`].
#[derive(Debug)]
pub struct MeshGuard {
    local_id: EndpointId,
    policy: ArcSwap<CompiledPolicy>,
    conntrack: Mutex<Conntrack>,
    stats: Arc<GuardStats>,
}

impl MeshGuard {
    pub fn new(local_id: EndpointId, initial_policy: Arc<CompiledPolicy>) -> Self {
        Self {
            local_id,
            policy: ArcSwap::from(initial_policy),
            conntrack: Mutex::new(Conntrack::default()),
            stats: Arc::new(GuardStats::default()),
        }
    }

    /// Atomically swaps in a new compiled policy and flushes conntrack so
    /// newly revoked rules or peers take effect immediately.
    pub fn update_policy(&self, next: Arc<CompiledPolicy>) {
        self.policy.store(next);
        self.conntrack
            .lock()
            .expect("conntrack lock poisoned")
            .clear();
    }

    pub fn policy(&self) -> Arc<CompiledPolicy> {
        self.policy.load_full()
    }

    pub fn stats(&self) -> &Arc<GuardStats> {
        &self.stats
    }

    /// Inspects an inbound packet received from `remote_id`.
    pub fn check_ingress(&self, remote_id: EndpointId, packet: &ZCPacket) -> GuardDecision {
        self.check_packet(remote_id, packet, false, Instant::now())
    }

    /// Inspects an outbound packet about to be sent to `remote_id`.
    pub fn check_egress(&self, remote_id: EndpointId, packet: &ZCPacket) -> GuardDecision {
        self.check_packet(remote_id, packet, true, Instant::now())
    }

    pub(crate) fn check_packet(
        &self,
        remote_id: EndpointId,
        packet: &ZCPacket,
        is_egress: bool,
        now: Instant,
    ) -> GuardDecision {
        match self.evaluate(remote_id, packet, is_egress, now) {
            Ok(is_data) => {
                if is_data {
                    self.stats.allowed_data.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.stats.allowed_control.fetch_add(1, Ordering::Relaxed);
                }
                GuardDecision::Allow
            }
            Err(reason) => {
                self.stats.record_drop(reason);
                GuardDecision::Deny(reason)
            }
        }
    }

    fn evaluate(
        &self,
        remote_id: EndpointId,
        packet: &ZCPacket,
        is_egress: bool,
        now: Instant,
    ) -> Result<bool, GuardDropReason> {
        let hdr = packet
            .peer_manager_header()
            .ok_or(GuardDropReason::MalformedHeader)?;

        let policy = self.policy.load();
        let local_ip = policy
            .ipv4_of(&self.local_id)
            .ok_or(GuardDropReason::NotAMember)?;
        let remote_ip = policy
            .ipv4_of(&remote_id)
            .ok_or(GuardDropReason::NotAMember)?;

        // D5: fail closed if EasyTier encryption, compression, or exit-node marker is set.
        if hdr.is_encrypted() || hdr.is_compressed() || hdr.is_exit_node() {
            return Err(GuardDropReason::ForbiddenFlags);
        }

        let ptype = hdr.packet_type;
        if is_allowed_control_type(ptype) {
            return Ok(false);
        }
        if ptype != PacketType::Data as u8 {
            return Err(GuardDropReason::DisallowedPacketType);
        }

        // D4: no multi-hop peer forwarding for data packets. EasyTier sets
        // `forward_counter = 1` on creation and increments once to `2` on direct send.
        if hdr.forward_counter > 2 {
            return Err(GuardDropReason::ForwardedData);
        }

        let parsed = parse_ipv4_packet(packet.payload())?;

        // D4: cryptokey routing address binding.
        if is_egress {
            if parsed.src_ip != local_ip || parsed.dst_ip != remote_ip {
                return Err(GuardDropReason::AddressSpoof);
            }
        } else if parsed.src_ip != remote_ip || parsed.dst_ip != local_ip {
            return Err(GuardDropReason::AddressSpoof);
        }

        self.check_l4(
            &policy, remote_id, local_ip, remote_ip, parsed.l4, is_egress, now,
        )?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_l4(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        l4: ParsedL4,
        is_egress: bool,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        let (src_id, dst_id, init_dir, reply_dir) = if is_egress {
            (
                self.local_id,
                remote_id,
                FlowDirection::Outbound,
                FlowDirection::Inbound,
            )
        } else {
            (
                remote_id,
                self.local_id,
                FlowDirection::Inbound,
                FlowDirection::Outbound,
            )
        };

        match l4 {
            ParsedL4::Tcp {
                src_port,
                dst_port,
                is_pure_syn,
            } => self.check_port_flow(
                policy,
                src_id,
                dst_id,
                remote_id,
                IpProto::Tcp,
                local_ip,
                remote_ip,
                src_port,
                dst_port,
                is_egress,
                is_pure_syn,
                init_dir,
                reply_dir,
                now,
            ),
            ParsedL4::Udp { src_port, dst_port } => self.check_port_flow(
                policy,
                src_id,
                dst_id,
                remote_id,
                IpProto::Udp,
                local_ip,
                remote_ip,
                src_port,
                dst_port,
                is_egress,
                false,
                init_dir,
                reply_dir,
                now,
            ),
            ParsedL4::IcmpEchoRequest { id } => {
                if policy.allows(src_id, dst_id, IpProto::Icmp, None) {
                    let key = FlowKey {
                        peer: remote_id,
                        proto: IpProto::Icmp,
                        local_ip,
                        remote_ip,
                        local_port: id,
                        remote_port: 0,
                        direction: init_dir,
                    };
                    self.conntrack
                        .lock()
                        .expect("conntrack lock poisoned")
                        .record(key, now);
                    return Ok(());
                }
                Err(GuardDropReason::PolicyDenied)
            }
            ParsedL4::IcmpEchoReply { id } => {
                let reply_key = FlowKey {
                    peer: remote_id,
                    proto: IpProto::Icmp,
                    local_ip,
                    remote_ip,
                    local_port: id,
                    remote_port: 0,
                    direction: reply_dir,
                };
                if self
                    .conntrack
                    .lock()
                    .expect("conntrack lock poisoned")
                    .check_and_refresh(&reply_key, now)
                    || policy.allows(src_id, dst_id, IpProto::Icmp, None)
                {
                    return Ok(());
                }
                Err(GuardDropReason::PolicyDenied)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_port_flow(
        &self,
        policy: &CompiledPolicy,
        src_id: EndpointId,
        dst_id: EndpointId,
        remote_id: EndpointId,
        proto: IpProto,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        is_egress: bool,
        block_reply: bool,
        init_dir: FlowDirection,
        reply_dir: FlowDirection,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        let (local_port, remote_port) = if is_egress {
            (src_port, dst_port)
        } else {
            (dst_port, src_port)
        };
        if policy.allows(src_id, dst_id, proto, Some(dst_port)) {
            let key = FlowKey {
                peer: remote_id,
                proto,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                direction: init_dir,
            };
            self.conntrack
                .lock()
                .expect("conntrack lock poisoned")
                .record(key, now);
            return Ok(());
        }
        if block_reply {
            return Err(GuardDropReason::PolicyDenied);
        }
        let reply_key = FlowKey {
            peer: remote_id,
            proto,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            direction: reply_dir,
        };
        if self
            .conntrack
            .lock()
            .expect("conntrack lock poisoned")
            .check_and_refresh(&reply_key, now)
        {
            Ok(())
        } else {
            Err(GuardDropReason::PolicyDenied)
        }
    }
}

fn is_allowed_control_type(packet_type: u8) -> bool {
    matches!(
        packet_type,
        x if x == PacketType::HandShake as u8
            || x == PacketType::Ping as u8
            || x == PacketType::Pong as u8
            || x == PacketType::RpcReq as u8
            || x == PacketType::RpcResp as u8
    )
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
