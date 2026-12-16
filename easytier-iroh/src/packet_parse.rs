//! Fail-closed IPv4 + TCP/UDP/ICMPv4 packet parser for [`MeshGuard`](crate::guard::MeshGuard).
//!
//! Rejects non-IPv4 packets, truncated headers, invalid lengths, IPv4 fragments
//! (MF bit or non-zero fragment offset), unsupported IP protocols, and
//! malformed L4 headers. Supports stateful PMTUD via ICMP Type 3 Code 4.

use std::net::Ipv4Addr;

use crate::{guard::GuardDropReason, policy::IpProto};

pub(crate) const IP_PROTO_ICMP: u8 = 1;
pub(crate) const IP_PROTO_TCP: u8 = 6;
pub(crate) const IP_PROTO_UDP: u8 = 17;

pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;

pub(crate) const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub(crate) const ICMP_TYPE_DEST_UNREACH: u8 = 3;
pub(crate) const ICMP_CODE_FRAG_NEEDED: u8 = 4;
pub(crate) const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// Parsed L4 header fields inspected by the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedL4 {
    Tcp {
        src_port: u16,
        dst_port: u16,
        is_pure_syn: bool,
        has_fin: bool,
        has_rst: bool,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    IcmpEchoRequest {
        id: u16,
    },
    IcmpEchoReply {
        id: u16,
    },
    /// ICMP Destination Unreachable / Fragmentation Needed (Type 3, Code 4)
    /// carrying the embedded original IPv4 + 8-byte L4 header for PMTUD.
    IcmpFragNeeded {
        orig_src_ip: Ipv4Addr,
        orig_dst_ip: Ipv4Addr,
        orig_proto: IpProto,
        orig_src_port: u16,
        orig_dst_port: u16,
    },
}

/// Strictly parsed IPv4 + L4 packet summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4 {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub l4: ParsedL4,
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let pair = buf.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([*pair.first()?, *pair.get(1)?]))
}

fn read_ipv4(buf: &[u8], offset: usize) -> Option<Ipv4Addr> {
    let octets = buf.get(offset..offset + 4)?;
    Some(Ipv4Addr::new(
        *octets.first()?,
        *octets.get(1)?,
        *octets.get(2)?,
        *octets.get(3)?,
    ))
}

/// Fail-closed IPv4 + TCP/UDP/ICMPv4 parser.
pub fn parse_ipv4_packet(payload: &[u8]) -> Result<ParsedIpv4, GuardDropReason> {
    let first = *payload.first().ok_or(GuardDropReason::MalformedIp)?;
    if payload.len() < 20 || (first >> 4) != 4 {
        return Err(GuardDropReason::MalformedIp);
    }
    let ihl = usize::from(first & 0x0f) * 4;
    // Reject IPv4 options (e.g. LSRR/SSRR source routing); only standard 20-byte headers allowed.
    if ihl != 20 || ihl > payload.len() {
        return Err(GuardDropReason::MalformedIp);
    }
    let total_len = usize::from(read_u16_be(payload, 2).ok_or(GuardDropReason::MalformedIp)?);
    if total_len < ihl || total_len > payload.len() {
        return Err(GuardDropReason::MalformedIp);
    }
    // Reject all IPv4 fragments (More Fragments bit 0x2000 or non-zero offset 0x1fff).
    let flags_frag = read_u16_be(payload, 6).ok_or(GuardDropReason::MalformedIp)?;
    if flags_frag & 0x3fff != 0 {
        return Err(GuardDropReason::FragmentedIp);
    }

    let src_ip = read_ipv4(payload, 12).ok_or(GuardDropReason::MalformedIp)?;
    let dst_ip = read_ipv4(payload, 16).ok_or(GuardDropReason::MalformedIp)?;
    let transport = payload
        .get(ihl..total_len)
        .ok_or(GuardDropReason::MalformedIp)?;
    let proto = *payload.get(9).ok_or(GuardDropReason::MalformedIp)?;

    let l4 = match proto {
        IP_PROTO_TCP => parse_tcp(transport)?,
        IP_PROTO_UDP => parse_udp(transport)?,
        IP_PROTO_ICMP => parse_icmp(transport)?,
        _ => return Err(GuardDropReason::UnsupportedIpProto),
    };

    Ok(ParsedIpv4 { src_ip, dst_ip, l4 })
}

fn parse_tcp(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    if buf.len() < 20 {
        return Err(GuardDropReason::MalformedL4);
    }
    let data_offset = usize::from((*buf.get(12).ok_or(GuardDropReason::MalformedL4)?) >> 4) * 4;
    if data_offset < 20 || data_offset > buf.len() {
        return Err(GuardDropReason::MalformedL4);
    }
    let src_port = read_u16_be(buf, 0).ok_or(GuardDropReason::MalformedL4)?;
    let dst_port = read_u16_be(buf, 2).ok_or(GuardDropReason::MalformedL4)?;
    if src_port == 0 || dst_port == 0 {
        return Err(GuardDropReason::MalformedL4);
    }
    let flags = *buf.get(13).ok_or(GuardDropReason::MalformedL4)?;
    let has_syn = flags & TCP_FLAG_SYN != 0;
    let has_fin = flags & TCP_FLAG_FIN != 0;
    let has_rst = flags & TCP_FLAG_RST != 0;
    let has_ack = flags & TCP_FLAG_ACK != 0;
    // Reject illegal TCP flag combinations (null, SYN+FIN, SYN+RST, FIN+RST,
    // and ACK-less non-SYN/non-RST probes such as bare FIN/PSH/URG/Xmas scans).
    if flags == 0
        || (has_syn && has_fin)
        || (has_syn && has_rst)
        || (has_fin && has_rst)
        || (!has_ack && !has_syn && !has_rst)
    {
        return Err(GuardDropReason::MalformedL4);
    }
    let is_pure_syn = has_syn && !has_ack;
    Ok(ParsedL4::Tcp {
        src_port,
        dst_port,
        is_pure_syn,
        has_fin,
        has_rst,
    })
}

fn parse_udp(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    if buf.len() < 8 {
        return Err(GuardDropReason::MalformedL4);
    }
    let udp_len = usize::from(read_u16_be(buf, 4).ok_or(GuardDropReason::MalformedL4)?);
    if udp_len < 8 || udp_len > buf.len() {
        return Err(GuardDropReason::MalformedL4);
    }
    let src_port = read_u16_be(buf, 0).ok_or(GuardDropReason::MalformedL4)?;
    let dst_port = read_u16_be(buf, 2).ok_or(GuardDropReason::MalformedL4)?;
    if src_port == 0 || dst_port == 0 {
        return Err(GuardDropReason::MalformedL4);
    }
    Ok(ParsedL4::Udp { src_port, dst_port })
}

fn parse_icmp(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    if buf.len() < 8 {
        return Err(GuardDropReason::MalformedL4);
    }
    let icmp_type = *buf.first().ok_or(GuardDropReason::MalformedL4)?;
    let icmp_code = *buf.get(1).ok_or(GuardDropReason::MalformedL4)?;
    match (icmp_type, icmp_code) {
        (ICMP_TYPE_ECHO_REQUEST, 0) => {
            let id = read_u16_be(buf, 4).ok_or(GuardDropReason::MalformedL4)?;
            Ok(ParsedL4::IcmpEchoRequest { id })
        }
        (ICMP_TYPE_ECHO_REPLY, 0) => {
            let id = read_u16_be(buf, 4).ok_or(GuardDropReason::MalformedL4)?;
            Ok(ParsedL4::IcmpEchoReply { id })
        }
        (ICMP_TYPE_DEST_UNREACH, ICMP_CODE_FRAG_NEEDED) => parse_icmp_frag_needed(buf),
        _ => Err(GuardDropReason::MalformedL4),
    }
}

fn parse_icmp_frag_needed(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    // 8-byte ICMP header + 20-byte embedded IPv4 header + >= 8-byte embedded L4 header.
    let inner = buf.get(8..).ok_or(GuardDropReason::MalformedL4)?;
    let first = *inner.first().ok_or(GuardDropReason::MalformedL4)?;
    if inner.len() < 28 || (first >> 4) != 4 {
        return Err(GuardDropReason::MalformedL4);
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl != 20 || inner.len() < ihl + 8 {
        return Err(GuardDropReason::MalformedL4);
    }
    let orig_src_ip = read_ipv4(inner, 12).ok_or(GuardDropReason::MalformedL4)?;
    let orig_dst_ip = read_ipv4(inner, 16).ok_or(GuardDropReason::MalformedL4)?;
    let orig_l4 = inner
        .get(ihl..ihl + 8)
        .ok_or(GuardDropReason::MalformedL4)?;
    let proto_byte = *inner.get(9).ok_or(GuardDropReason::MalformedL4)?;
    let (orig_proto, orig_src_port, orig_dst_port) = match proto_byte {
        IP_PROTO_TCP => {
            let sp = read_u16_be(orig_l4, 0).ok_or(GuardDropReason::MalformedL4)?;
            let dp = read_u16_be(orig_l4, 2).ok_or(GuardDropReason::MalformedL4)?;
            if sp == 0 || dp == 0 {
                return Err(GuardDropReason::MalformedL4);
            }
            (IpProto::Tcp, sp, dp)
        }
        IP_PROTO_UDP => {
            let sp = read_u16_be(orig_l4, 0).ok_or(GuardDropReason::MalformedL4)?;
            let dp = read_u16_be(orig_l4, 2).ok_or(GuardDropReason::MalformedL4)?;
            if sp == 0 || dp == 0 {
                return Err(GuardDropReason::MalformedL4);
            }
            (IpProto::Udp, sp, dp)
        }
        IP_PROTO_ICMP => {
            let id = read_u16_be(orig_l4, 4).ok_or(GuardDropReason::MalformedL4)?;
            (IpProto::Icmp, id, 0)
        }
        _ => return Err(GuardDropReason::MalformedL4),
    };
    Ok(ParsedL4::IcmpFragNeeded {
        orig_src_ip,
        orig_dst_ip,
        orig_proto,
        orig_src_port,
        orig_dst_port,
    })
}
