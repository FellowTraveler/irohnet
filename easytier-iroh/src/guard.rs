//! Fail-closed per-tunnel mesh guard (design decisions D3, D4, D5).
//!
//! Runs inside [`IrohTunnel`](crate::tunnel::IrohTunnel) on both ingress and
//! egress where both the cryptographically proven remote [`EndpointId`] and
//! the plaintext EasyTier [`ZCPacket`] are available. Every parse error,
//! unknown packet type, forbidden flag, fragmented IP packet, spoofed address,
//! or policy miss fails closed (drop + atomic counter).

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Instant,
};

use arc_swap::ArcSwap;
use easytier_core::packet::{PacketType, ZCPacket};
use iroh::EndpointId;

use crate::{
    conntrack::{Conntrack, FlowDirection, FlowKey, TcpCloseState},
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
    LocalMulticastEgress,
    PolicyDenied,
    ControlRateLimited,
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
    pub local_multicast_egress: AtomicU64,
    pub policy_denied: AtomicU64,
    pub control_rate_limited: AtomicU64,
    pub dropped_ingress: AtomicU64,
    pub dropped_egress: AtomicU64,
}

impl GuardStats {
    fn record_drop(&self, reason: GuardDropReason, is_egress: bool) {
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
    }
}

/// Per-peer token bucket limiting control-plane packet rate (`HandShake`/`Ping`/`Pong`/`Rpc*`)
/// so a compromised peer cannot flood EasyTier's internal control/RPC queues.
const CONTROL_RATE_PER_SEC: f64 = 250.0;
const CONTROL_BURST: f64 = 500.0;

#[derive(Debug, Clone, Copy)]
struct ControlBucket {
    tokens: f64,
    last_refill: Instant,
}

impl ControlBucket {
    fn new(now: Instant) -> Self {
        Self {
            tokens: CONTROL_BURST,
            last_refill: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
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

/// Shared, dynamically updatable mesh guard installed on every [`IrohTunnel`].
#[derive(Debug)]
pub struct MeshGuard {
    local_id: EndpointId,
    /// Local EasyTier `peer_id` learned on the first outbound `HandShake` (or set explicitly).
    /// Enforces zero multi-hop forwarding across peers for `RpcReq`/`RpcResp`/`Data`.
    local_easytier_peer_id: AtomicU32,
    policy: ArcSwap<CompiledPolicy>,
    conntrack: Mutex<Conntrack>,
    control_buckets: Mutex<HashMap<EndpointId, ControlBucket>>,
    stats: Arc<GuardStats>,
}

impl MeshGuard {
    pub fn new(local_id: EndpointId, initial_policy: Arc<CompiledPolicy>) -> Self {
        let mut ct = Conntrack::default();
        ct.clear_for_serial(initial_policy.serial());
        Self {
            local_id,
            local_easytier_peer_id: AtomicU32::new(0),
            policy: ArcSwap::from(initial_policy),
            conntrack: Mutex::new(ct),
            control_buckets: Mutex::new(HashMap::new()),
            stats: Arc::new(GuardStats::default()),
        }
    }

    /// Explicitly binds this guard's local EasyTier `peer_id` for strict
    /// zero-forwarding checks on routed packet types (`RpcReq`/`RpcResp`/`Data`).
    pub fn set_local_easytier_peer_id(&self, peer_id: u32) {
        if peer_id != 0 {
            self.local_easytier_peer_id
                .store(peer_id, Ordering::Release);
        }
    }

    /// Atomically swaps in a new compiled policy, advances the conntrack serial fence,
    /// and flushes tracked flows + stale control buckets so newly revoked rules or peers
    /// take effect immediately without races.
    pub fn update_policy(&self, next: Arc<CompiledPolicy>) {
        let new_serial = next.serial();
        self.policy.store(next);
        self.conntrack
            .lock()
            .expect("conntrack lock poisoned")
            .clear_for_serial(new_serial);
        self.control_buckets
            .lock()
            .expect("control_buckets lock poisoned")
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
                self.stats.record_drop(reason, is_egress);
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

        // D5: fail closed if EasyTier encryption, compression, or no-proxy bypass flags are set.
        if hdr.is_encrypted() || hdr.is_compressed() || hdr.is_no_proxy() {
            return Err(GuardDropReason::ForbiddenFlags);
        }

        // D4: no multi-hop peer forwarding for either control or data packets. EasyTier sets
        // `forward_counter = 1` on creation and increments once to `2` on direct send.
        // Reject 0 (spoofed counter) as well as > 2 (multi-hop).
        if hdr.forward_counter == 0 || hdr.forward_counter > 2 {
            return Err(GuardDropReason::ForwardedData);
        }

        let is_exit_flag = hdr.is_exit_node();
        let ptype = hdr.packet_type;

        // Learn local EasyTier peer_id from our own outbound HandShake and enforce
        // zero multi-hop forwarding on routed packet types (RpcReq, RpcResp, Data).
        if is_egress && ptype == PacketType::HandShake as u8 {
            let from_id = hdr.from_peer_id.get();
            if from_id != 0 {
                let _ = self.local_easytier_peer_id.compare_exchange(
                    0,
                    from_id,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        let is_routed_type = ptype == PacketType::Data as u8
            || ptype == PacketType::RpcReq as u8
            || ptype == PacketType::RpcResp as u8;
        if is_routed_type {
            let local_et_id = self.local_easytier_peer_id.load(Ordering::Acquire);
            if local_et_id != 0 {
                if is_egress && hdr.from_peer_id.get() != local_et_id {
                    return Err(GuardDropReason::ForwardedData);
                }
                if !is_egress && hdr.to_peer_id.get() != local_et_id {
                    return Err(GuardDropReason::ForwardedData);
                }
            }
        }
        if is_allowed_control_type(ptype) {
            if is_exit_flag {
                return Err(GuardDropReason::ForbiddenFlags);
            }
            if !is_egress {
                let mut buckets = self
                    .control_buckets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let bucket = buckets
                    .entry(remote_id)
                    .or_insert_with(|| ControlBucket::new(now));
                if !bucket.take(now) {
                    return Err(GuardDropReason::ControlRateLimited);
                }
            }
            return Ok(false);
        }
        if ptype != PacketType::Data as u8 {
            return Err(GuardDropReason::DisallowedPacketType);
        }

        let parsed = parse_ipv4_packet(packet.payload())?;
        let scope = classify_route_scope(
            &policy,
            self.local_id,
            remote_id,
            local_ip,
            remote_ip,
            parsed.src_ip,
            parsed.dst_ip,
            is_egress,
            is_exit_flag,
        )?;
        let (ct_local_ip, ct_remote_ip) = if is_egress {
            (parsed.src_ip, parsed.dst_ip)
        } else {
            (parsed.dst_ip, parsed.src_ip)
        };

        self.check_l4(
            &policy,
            remote_id,
            scope,
            ct_local_ip,
            ct_remote_ip,
            parsed.l4,
            is_egress,
            now,
        )?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_l4(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        scope: RouteScope,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        l4: ParsedL4,
        is_egress: bool,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        let (init_dir, reply_dir) = if is_egress {
            (FlowDirection::Outbound, FlowDirection::Inbound)
        } else {
            (FlowDirection::Inbound, FlowDirection::Outbound)
        };

        match l4 {
            ParsedL4::Tcp {
                src_port,
                dst_port,
                is_pure_syn,
                has_fin,
                has_rst,
            } => {
                let close_state = if has_rst {
                    TcpCloseState::Rst
                } else if has_fin {
                    TcpCloseState::Fin
                } else {
                    TcpCloseState::Open
                };
                self.check_port_flow(
                    policy,
                    remote_id,
                    scope,
                    IpProto::Tcp,
                    local_ip,
                    remote_ip,
                    src_port,
                    dst_port,
                    is_egress,
                    is_pure_syn,
                    close_state,
                    init_dir,
                    reply_dir,
                    now,
                )
            }
            ParsedL4::Udp { src_port, dst_port } => self.check_port_flow(
                policy,
                remote_id,
                scope,
                IpProto::Udp,
                local_ip,
                remote_ip,
                src_port,
                dst_port,
                is_egress,
                false,
                TcpCloseState::Open,
                init_dir,
                reply_dir,
                now,
            ),
            ParsedL4::IcmpEchoRequest { id } => {
                if self.scope_allows_initiation(
                    policy,
                    remote_id,
                    scope,
                    IpProto::Icmp,
                    None,
                    is_egress,
                ) {
                    let key = FlowKey {
                        peer: remote_id,
                        proto: IpProto::Icmp,
                        local_ip,
                        remote_ip,
                        local_port: id,
                        remote_port: 0,
                        direction: init_dir,
                    };
                    if self
                        .conntrack
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_for_serial(policy.serial(), key, now, false)
                    {
                        return Ok(());
                    }
                    return Err(GuardDropReason::PolicyDenied);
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
                    .unwrap_or_else(|e| e.into_inner())
                    .check_and_refresh_for_serial(policy.serial(), &reply_key, now, false)
                    || (matches!(scope, RouteScope::MeshDevice)
                        && self.scope_allows_initiation(
                            policy,
                            remote_id,
                            scope,
                            IpProto::Icmp,
                            None,
                            is_egress,
                        ))
                {
                    return Ok(());
                }
                Err(GuardDropReason::PolicyDenied)
            }
            ParsedL4::IcmpFragNeeded {
                orig_src_ip,
                orig_dst_ip,
                orig_proto,
                orig_src_port,
                orig_dst_port,
            } => {
                // Stateful PMTUD: outer ICMP dst must match the original packet's sender,
                // and the embedded 5-tuple must match an already-live conntrack flow.
                let outer_dst = if is_egress { remote_ip } else { local_ip };
                if orig_src_ip != outer_dst {
                    return Err(GuardDropReason::AddressSpoof);
                }
                let (ct_orig_local_ip, ct_orig_remote_ip, ct_orig_local_port, ct_orig_remote_port) =
                    if is_egress {
                        (orig_dst_ip, orig_src_ip, orig_dst_port, orig_src_port)
                    } else {
                        (orig_src_ip, orig_dst_ip, orig_src_port, orig_dst_port)
                    };
                let ct = self.conntrack.lock().unwrap_or_else(|e| e.into_inner());
                let matches_live = [FlowDirection::Outbound, FlowDirection::Inbound]
                    .into_iter()
                    .any(|direction| {
                        let key = FlowKey {
                            peer: remote_id,
                            proto: orig_proto,
                            local_ip: ct_orig_local_ip,
                            remote_ip: ct_orig_remote_ip,
                            local_port: ct_orig_local_port,
                            remote_port: ct_orig_remote_port,
                            direction,
                        };
                        ct.contains_live(policy.serial(), &key, now)
                    });
                if matches_live {
                    Ok(())
                } else {
                    Err(GuardDropReason::PolicyDenied)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_port_flow(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        scope: RouteScope,
        proto: IpProto,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        is_egress: bool,
        is_pure_syn: bool,
        close_state: TcpCloseState,
        init_dir: FlowDirection,
        reply_dir: FlowDirection,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        let (local_port, remote_port) = if is_egress {
            (src_port, dst_port)
        } else {
            (dst_port, src_port)
        };
        let reply_key = FlowKey {
            peer: remote_id,
            proto,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            direction: reply_dir,
        };
        if self.scope_allows_initiation(policy, remote_id, scope, proto, Some(dst_port), is_egress)
        {
            let mut ct = self.conntrack.lock().unwrap_or_else(|e| e.into_inner());
            // Under symmetric policies, reuse an existing reverse conntrack entry
            // for non-SYN packets instead of double-counting one flow as two entries.
            if !is_pure_syn
                && ct.check_and_refresh_for_serial_detailed(
                    policy.serial(),
                    &reply_key,
                    now,
                    close_state,
                )
            {
                return Ok(());
            }
            let key = FlowKey {
                peer: remote_id,
                proto,
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                direction: init_dir,
            };
            // Do not allow bare FIN/RST to open a brand-new conntrack pinhole; if a flow
            // already exists, shorten its TTL cleanly. Still fail closed on stale policy serial.
            let ok = if proto == IpProto::Tcp && close_state != TcpCloseState::Open {
                if policy.serial() < ct.policy_serial() {
                    false
                } else {
                    ct.refresh_existing_initiator_detailed(policy.serial(), &key, now, close_state);
                    true
                }
            } else {
                ct.record_for_serial_detailed(policy.serial(), key, now, is_pure_syn, close_state)
            };
            return if ok {
                Ok(())
            } else {
                Err(GuardDropReason::PolicyDenied)
            };
        }
        if is_pure_syn {
            return Err(GuardDropReason::PolicyDenied);
        }
        if self
            .conntrack
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_and_refresh_for_serial_detailed(policy.serial(), &reply_key, now, close_state)
        {
            Ok(())
        } else {
            Err(GuardDropReason::PolicyDenied)
        }
    }

    fn scope_allows_initiation(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        scope: RouteScope,
        proto: IpProto,
        dst_port: Option<u16>,
        is_egress: bool,
    ) -> bool {
        match scope {
            RouteScope::MeshDevice => {
                let (src_id, dst_id) = if is_egress {
                    (self.local_id, remote_id)
                } else {
                    (remote_id, self.local_id)
                };
                policy.allows(src_id, dst_id, proto, dst_port)
            }
            RouteScope::SubnetRequest { initiator, dst_ip } => {
                policy.allows_cidr(initiator, dst_ip, proto, dst_port)
            }
            RouteScope::ExitRequest { initiator } => policy.allows_exit(initiator, proto, dst_port),
            RouteScope::SubnetReply | RouteScope::ExitReply => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteScope {
    MeshDevice,
    SubnetRequest {
        initiator: EndpointId,
        dst_ip: Ipv4Addr,
    },
    SubnetReply,
    ExitRequest {
        initiator: EndpointId,
    },
    ExitReply,
}

#[allow(clippy::too_many_arguments)]
fn classify_route_scope(
    policy: &CompiledPolicy,
    local_id: EndpointId,
    remote_id: EndpointId,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    is_egress: bool,
    is_exit_flag: bool,
) -> Result<RouteScope, GuardDropReason> {
    let subnet = policy.subnet();
    let (expected_mesh_src, expected_mesh_dst, initiator, gateway) = if is_egress {
        (local_ip, remote_ip, local_id, remote_id)
    } else {
        (remote_ip, local_ip, remote_id, local_id)
    };

    if src_ip == expected_mesh_src && dst_ip == expected_mesh_dst {
        return if is_exit_flag {
            Err(GuardDropReason::ForbiddenFlags)
        } else {
            Ok(RouteScope::MeshDevice)
        };
    }

    // Benign local OS multicast/broadcast noise emitted on utun (e.g., mDNS/SSDP)
    // is still dropped fail-closed on egress, but counted separately from spoofing.
    if is_egress
        && !is_exit_flag
        && src_ip == expected_mesh_src
        && (dst_ip.is_multicast() || dst_ip.is_broadcast() || dst_ip == subnet.last_address())
    {
        return Err(GuardDropReason::LocalMulticastEgress);
    }

    // Forward direction: mesh device -> external subnet or exit node.
    if src_ip == expected_mesh_src && !subnet.contains(&dst_ip) {
        if is_exit_flag {
            // Prevent exit-node SSRF to host loopback/link-local/metadata/multicast/reserved
            // addresses, and prevent EXIT_NODE flag from bypassing explicit `cidr:` subnet rules.
            if is_non_routable_external_dest(dst_ip) || policy.any_advertises_ip(dst_ip) {
                return Err(GuardDropReason::AddressSpoof);
            }
            return if policy.is_exit_node(&gateway) {
                Ok(RouteScope::ExitRequest { initiator })
            } else {
                Err(GuardDropReason::ForbiddenFlags)
            };
        }
        if is_forbidden_subnet_dest(dst_ip) {
            return Err(GuardDropReason::AddressSpoof);
        }
        return if policy.advertises_ip(&gateway, dst_ip) {
            Ok(RouteScope::SubnetRequest { initiator, dst_ip })
        } else {
            Err(GuardDropReason::AddressSpoof)
        };
    }

    // Return direction: external host (via authorized router/exit) -> mesh device.
    let reply_origin = if is_egress { local_id } else { remote_id };
    if !subnet.contains(&src_ip) && dst_ip == expected_mesh_dst {
        if is_exit_flag {
            return Err(GuardDropReason::ForbiddenFlags);
        }
        if policy.advertises_ip(&reply_origin, src_ip) && !is_forbidden_subnet_dest(src_ip) {
            return Ok(RouteScope::SubnetReply);
        }
        if policy.is_exit_node(&reply_origin) && !is_non_routable_external_dest(src_ip) {
            return Ok(RouteScope::ExitReply);
        }
    }

    Err(GuardDropReason::AddressSpoof)
}

fn is_forbidden_subnet_dest(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.octets()[0] == 0
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.octets()[0] >= 240
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_non_routable_external_dest(ip: Ipv4Addr) -> bool {
    is_forbidden_subnet_dest(ip) || ip.is_link_local() || ip.is_private() || is_cgnat_v4(ip)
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
