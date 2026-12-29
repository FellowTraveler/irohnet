//! Pure DNS wire query classification, delegation matching, and local authoritative answering.

use std::net::{Ipv4Addr, SocketAddr};

use super::{
    DnsCatalog,
    wire::{
        MAX_UDP_DNS_BYTES, OPCODE_QUERY, OPCODE_UPDATE, QCLASS_ANY, QCLASS_IN, QTYPE_A, QTYPE_ANY,
        QTYPE_PTR, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED,
        build_answer_response, build_error_response, build_servfail_response, encode_dns_name,
        has_edns_opt, parse_in_addr_arpa, parse_question_name,
    },
};

/// Routing decision for one incoming wire DNS packet.
pub(super) enum DnsAction {
    Drop,
    LocalReply(Vec<u8>),
    Forward {
        upstreams: Vec<SocketAddr>,
        servfail_reply: Vec<u8>,
    },
}

/// Parses one raw UDP DNS query and builds a local wire-format DNS response.
///
/// Returns `None` if the input is too short to contain a DNS header or is
/// already a DNS response (`QR = 1`). Delegated queries return `SERVFAIL`
/// here because synchronous handling has no network transport.
pub fn handle_dns_query(packet: &[u8], tld: &str, catalog: &DnsCatalog) -> Option<Vec<u8>> {
    match classify_dns_packet(packet, tld, catalog, MAX_UDP_DNS_BYTES) {
        DnsAction::Drop => None,
        DnsAction::LocalReply(reply) => Some(reply),
        DnsAction::Forward { servfail_reply, .. } => Some(servfail_reply),
    }
}

pub(super) fn classify_dns_packet(
    packet: &[u8],
    tld: &str,
    catalog: &DnsCatalog,
    max_packet_len: usize,
) -> DnsAction {
    if packet.len() < 12 || packet.len() > max_packet_len {
        return DnsAction::Drop;
    }
    let Some((id, flags, qdcount, arcount)) = parse_header(packet) else {
        return DnsAction::Drop;
    };
    if flags & 0x8000 != 0 {
        return DnsAction::Drop;
    }
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let rd = flags & 0x0100 != 0;

    if opcode != OPCODE_QUERY && opcode != OPCODE_UPDATE {
        return DnsAction::LocalReply(build_error_response(
            id,
            rd,
            false,
            RCODE_NOTIMP,
            &[],
            None,
            false,
        ));
    }
    if qdcount != 1 {
        let rcode = if opcode == OPCODE_QUERY {
            RCODE_FORMERR
        } else {
            RCODE_NOTIMP
        };
        return DnsAction::LocalReply(build_error_response(id, rd, false, rcode, &[], None, false));
    }

    let Some(parsed) = parse_question_section(packet) else {
        return DnsAction::LocalReply(build_error_response(
            id,
            rd,
            false,
            RCODE_FORMERR,
            &[],
            None,
            false,
        ));
    };
    let has_edns = opcode == OPCODE_QUERY
        && arcount > 0
        && has_edns_opt(packet.get(parsed.qend + 4..).unwrap_or(&[]));

    if let Some(upstreams) = match_delegated_upstreams(&parsed.labels, tld, catalog) {
        return DnsAction::Forward {
            upstreams: upstreams.to_vec(),
            servfail_reply: build_servfail_response(id, opcode, rd, parsed.question, has_edns),
        };
    }

    if opcode != OPCODE_QUERY {
        return DnsAction::LocalReply(build_error_response(
            id,
            rd,
            false,
            RCODE_NOTIMP,
            &[],
            None,
            false,
        ));
    }

    DnsAction::LocalReply(answer_local_query(
        id,
        rd,
        parsed.question,
        &parsed.labels,
        parsed.qtype,
        parsed.qclass,
        tld,
        catalog,
        has_edns,
    ))
}

struct ParsedQuestion<'a> {
    labels: Vec<String>,
    question: &'a [u8],
    qtype: u16,
    qclass: u16,
    qend: usize,
}

fn parse_header(packet: &[u8]) -> Option<([u8; 2], u16, u16, u16)> {
    let id = [*packet.first()?, *packet.get(1)?];
    let flags = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    let qdcount = u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]);
    let arcount = u16::from_be_bytes([*packet.get(10)?, *packet.get(11)?]);
    Some((id, flags, qdcount, arcount))
}

fn parse_question_section(packet: &[u8]) -> Option<ParsedQuestion<'_>> {
    let (labels, qend) = parse_question_name(packet, 12)?;
    let end = qend.checked_add(4)?;
    let question = packet.get(12..end)?;
    let qtype_bytes = packet.get(qend..qend + 2)?;
    let qclass_bytes = packet.get(qend + 2..end)?;
    let qtype = u16::from_be_bytes([qtype_bytes[0], qtype_bytes[1]]);
    let qclass = u16::from_be_bytes([qclass_bytes[0], qclass_bytes[1]]);
    Some(ParsedQuestion {
        labels,
        question,
        qtype,
        qclass,
        qend,
    })
}

fn match_delegated_upstreams<'a>(
    labels: &[String],
    tld: &str,
    catalog: &'a DnsCatalog,
) -> Option<&'a [SocketAddr]> {
    if labels.len() >= 3
        && labels.get(labels.len() - 2).map(String::as_str) == Some("in-addr")
        && labels.last().map(String::as_str) == Some("arpa")
    {
        let qname = labels.join(".");
        return catalog.match_reverse_delegation(&qname);
    }
    let tld_lower = tld.to_ascii_lowercase();
    if labels.len() >= 2 && labels.last().map(String::as_str) == Some(tld_lower.as_str()) {
        let host = labels[..labels.len() - 1].join(".");
        return catalog.match_forward_delegation(&host);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn answer_local_query(
    id: [u8; 2],
    rd: bool,
    question: &[u8],
    labels: &[String],
    qtype: u16,
    qclass: u16,
    tld: &str,
    catalog: &DnsCatalog,
    has_edns: bool,
) -> Vec<u8> {
    if qclass != QCLASS_IN && qclass != QCLASS_ANY {
        return build_error_response(id, rd, false, RCODE_REFUSED, question, None, has_edns);
    }

    if let Some(ip) = parse_in_addr_arpa(labels) {
        return answer_reverse(id, rd, question, qtype, ip, tld, catalog, has_edns);
    }

    let tld_lower = tld.to_ascii_lowercase();
    if labels.last().map(String::as_str) != Some(tld_lower.as_str()) {
        return build_error_response(id, rd, false, RCODE_REFUSED, question, None, has_edns);
    }
    if labels.len() == 1 {
        return build_error_response(
            id,
            rd,
            true,
            RCODE_NOERROR,
            question,
            Some(&tld_lower),
            has_edns,
        );
    }
    let host = labels[..labels.len() - 1].join(".");
    let Some(ip) = catalog.resolve_name(&host) else {
        let rcode = if catalog.is_empty_non_terminal(&host) {
            RCODE_NOERROR
        } else {
            RCODE_NXDOMAIN
        };
        return build_error_response(id, rd, true, rcode, question, Some(&tld_lower), has_edns);
    };
    if qtype == QTYPE_A || qtype == QTYPE_ANY {
        build_answer_response(id, rd, question, QTYPE_A, &ip.octets(), has_edns)
    } else {
        build_error_response(
            id,
            rd,
            true,
            RCODE_NOERROR,
            question,
            Some(&tld_lower),
            has_edns,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn answer_reverse(
    id: [u8; 2],
    rd: bool,
    question: &[u8],
    qtype: u16,
    ip: Ipv4Addr,
    tld: &str,
    catalog: &DnsCatalog,
    has_edns: bool,
) -> Vec<u8> {
    if let Some(name) = catalog.resolve_ip(ip) {
        if qtype == QTYPE_PTR || qtype == QTYPE_ANY {
            let mut rdata = Vec::new();
            if encode_dns_name(&mut rdata, name, tld) {
                return build_answer_response(id, rd, question, QTYPE_PTR, &rdata, has_edns);
            }
        }
        return build_error_response(id, rd, true, RCODE_NOERROR, question, Some(tld), has_edns);
    }
    if catalog.contains_subnet_ip(ip) {
        return build_error_response(id, rd, true, RCODE_NXDOMAIN, question, Some(tld), has_edns);
    }
    build_error_response(id, rd, false, RCODE_REFUSED, question, None, has_edns)
}
