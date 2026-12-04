//! Fail-closed IPv4 + TCP/UDP/ICMPv4 packet parser for [`MeshGuard`](crate::guard::MeshGuard).
//!
//! Rejects non-IPv4 packets, truncated headers, invalid lengths, IPv4 fragments
//! (MF bit or non-zero fragment offset), unsupported IP protocols, and
//! malformed L4 headers.

use std::net::Ipv4Addr;

use crate::guard::GuardDropReason;

pub(crate) const IP_PROTO_ICMP: u8 = 1;
pub(crate) const IP_PROTO_TCP: u8 = 6;
pub(crate) const IP_PROTO_UDP: u8 = 17;

pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;

pub(crate) const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub(crate) const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// Parsed L4 header fields inspected by the guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParsedL4 {
    Tcp {
        src_port: u16,
        dst_port: u16,
        is_pure_syn: bool,
        is_closing: bool,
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
}

/// Strictly parsed IPv4 + L4 packet summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4 {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub l4: ParsedL4,
}

/// Fail-closed IPv4 + TCP/UDP/ICMPv4 parser.
pub fn parse_ipv4_packet(payload: &[u8]) -> Result<ParsedIpv4, GuardDropReason> {
    if payload.len() < 20 {
        return Err(GuardDropReason::MalformedIp);
    }
    if (payload[0] >> 4) != 4 {
        return Err(GuardDropReason::MalformedIp);
    }
    let ihl = usize::from(payload[0] & 0x0f) * 4;
    // Reject IPv4 options (e.g. LSRR/SSRR source routing); only standard 20-byte headers allowed.
    if ihl != 20 || ihl > payload.len() {
        return Err(GuardDropReason::MalformedIp);
    }
    let total_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if total_len < ihl || total_len > payload.len() {
        return Err(GuardDropReason::MalformedIp);
    }
    // Reject all IPv4 fragments (More Fragments bit 0x2000 or non-zero offset 0x1fff).
    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    if flags_frag & 0x3fff != 0 {
        return Err(GuardDropReason::FragmentedIp);
    }

    let src_ip = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
    let dst_ip = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);
    let transport = &payload[ihl..total_len];

    let l4 = match payload[9] {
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
    let data_offset = usize::from(buf[12] >> 4) * 4;
    if data_offset < 20 || data_offset > buf.len() {
        return Err(GuardDropReason::MalformedL4);
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    if src_port == 0 || dst_port == 0 {
        return Err(GuardDropReason::MalformedL4);
    }
    let flags = buf[13];
    let has_syn = flags & TCP_FLAG_SYN != 0;
    let has_fin = flags & TCP_FLAG_FIN != 0;
    let has_rst = flags & TCP_FLAG_RST != 0;
    // Reject illegal TCP flag combinations (null scan, SYN+FIN, SYN+RST, FIN+RST).
    if flags == 0 || (has_syn && has_fin) || (has_syn && has_rst) || (has_fin && has_rst) {
        return Err(GuardDropReason::MalformedL4);
    }
    let is_pure_syn = has_syn && (flags & TCP_FLAG_ACK == 0);
    let is_closing = has_fin || has_rst;
    Ok(ParsedL4::Tcp {
        src_port,
        dst_port,
        is_pure_syn,
        is_closing,
    })
}

fn parse_udp(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    if buf.len() < 8 {
        return Err(GuardDropReason::MalformedL4);
    }
    let udp_len = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if udp_len < 8 || udp_len > buf.len() {
        return Err(GuardDropReason::MalformedL4);
    }
    let src_port = u16::from_be_bytes([buf[0], buf[1]]);
    let dst_port = u16::from_be_bytes([buf[2], buf[3]]);
    if src_port == 0 || dst_port == 0 {
        return Err(GuardDropReason::MalformedL4);
    }
    Ok(ParsedL4::Udp { src_port, dst_port })
}

fn parse_icmp(buf: &[u8]) -> Result<ParsedL4, GuardDropReason> {
    if buf.len() < 8 || buf[1] != 0 {
        return Err(GuardDropReason::MalformedL4);
    }
    let id = u16::from_be_bytes([buf[4], buf[5]]);
    match buf[0] {
        ICMP_TYPE_ECHO_REQUEST => Ok(ParsedL4::IcmpEchoRequest { id }),
        ICMP_TYPE_ECHO_REPLY => Ok(ParsedL4::IcmpEchoReply { id }),
        _ => Err(GuardDropReason::MalformedL4),
    }
}
