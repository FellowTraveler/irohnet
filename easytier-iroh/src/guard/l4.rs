//! Layer-4 policy and stateful conntrack checks for [`MeshGuard`](super::MeshGuard).

use std::{net::Ipv4Addr, time::Instant};

use iroh::EndpointId;

use super::{MeshGuard, scope::RouteScope, stats::GuardDropReason};
use crate::{
    conntrack::{FlowDirection, FlowKey, TcpCloseState},
    packet_parse::ParsedL4,
    policy::{CompiledPolicy, IpProto},
};

impl MeshGuard {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_l4(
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
            ParsedL4::IcmpEchoRequest { id } => self.check_icmp_request(
                policy, remote_id, scope, local_ip, remote_ip, id, init_dir, is_egress, now,
            ),
            ParsedL4::IcmpEchoReply { id } => self.check_icmp_reply(
                policy, remote_id, scope, local_ip, remote_ip, id, reply_dir, is_egress, now,
            ),
            ParsedL4::IcmpFragNeeded {
                orig_src_ip,
                orig_dst_ip,
                orig_proto,
                orig_src_port,
                orig_dst_port,
            } => self.check_icmp_frag_needed(
                policy,
                remote_id,
                local_ip,
                remote_ip,
                orig_src_ip,
                orig_dst_ip,
                orig_proto,
                orig_src_port,
                orig_dst_port,
                is_egress,
                now,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_icmp_request(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        scope: RouteScope,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        id: u16,
        init_dir: FlowDirection,
        is_egress: bool,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        if !self.scope_allows_initiation(policy, remote_id, scope, IpProto::Icmp, None, is_egress) {
            return Err(GuardDropReason::PolicyDenied);
        }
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
            Ok(())
        } else {
            Err(GuardDropReason::PolicyDenied)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_icmp_reply(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        scope: RouteScope,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        id: u16,
        reply_dir: FlowDirection,
        is_egress: bool,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
        let reply_key = FlowKey {
            peer: remote_id,
            proto: IpProto::Icmp,
            local_ip,
            remote_ip,
            local_port: id,
            remote_port: 0,
            direction: reply_dir,
        };
        let (tracked, serial_current) = {
            let mut ct = self.conntrack.lock().unwrap_or_else(|e| e.into_inner());
            let tracked = ct.check_and_refresh_for_serial(policy.serial(), &reply_key, now, false);
            (tracked, policy.serial() >= ct.policy_serial())
        };
        if tracked
            || (serial_current
                && matches!(scope, RouteScope::MeshDevice)
                && self.scope_allows_initiation(
                    policy,
                    remote_id,
                    scope,
                    IpProto::Icmp,
                    None,
                    is_egress,
                ))
        {
            Ok(())
        } else {
            Err(GuardDropReason::PolicyDenied)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_icmp_frag_needed(
        &self,
        policy: &CompiledPolicy,
        remote_id: EndpointId,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        orig_src_ip: Ipv4Addr,
        orig_dst_ip: Ipv4Addr,
        orig_proto: IpProto,
        orig_src_port: u16,
        orig_dst_port: u16,
        is_egress: bool,
        now: Instant,
    ) -> Result<(), GuardDropReason> {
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
