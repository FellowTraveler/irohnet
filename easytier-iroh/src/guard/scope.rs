//! Route-scope classification and IPv4 anti-spoofing / SSRF checks for [`MeshGuard`](super::MeshGuard).

use std::net::Ipv4Addr;

use easytier_core::packet::PacketType;
use iroh::EndpointId;

use super::stats::GuardDropReason;
use crate::policy::CompiledPolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteScope {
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
pub(super) fn classify_route_scope(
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

pub(super) fn is_allowed_control_type(packet_type: u8) -> bool {
    matches!(
        packet_type,
        x if x == PacketType::HandShake as u8
            || x == PacketType::Ping as u8
            || x == PacketType::Pong as u8
            || x == PacketType::RpcReq as u8
            || x == PacketType::RpcResp as u8
    )
}
