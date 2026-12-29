//! RFC 1035 / EDNS0 wire-format DNS parsing and response encoding.

use std::net::Ipv4Addr;

/// DNS answer TTL in seconds (kept short so bundle updates reflect promptly).
pub(super) const DNS_TTL_SECS: u32 = 30;

/// Maximum accepted UDP DNS payload size (accommodates EDNS0/DNSSEC and RFC 2136 updates).
pub(super) const MAX_UDP_DNS_BYTES: usize = 4096;

/// Advertised EDNS0 UDP payload size in locally generated responses (RFC 9715).
const EDNS_ADVERTISED_UDP_BYTES: u16 = 1232;

pub(super) const OPCODE_QUERY: u8 = 0;
pub(super) const OPCODE_UPDATE: u8 = 5;

pub(super) const QTYPE_A: u16 = 1;
pub(super) const QTYPE_SOA: u16 = 6;
pub(super) const QTYPE_PTR: u16 = 12;
pub(super) const QTYPE_OPT: u16 = 41;
pub(super) const QTYPE_ANY: u16 = 255;
pub(super) const QCLASS_IN: u16 = 1;
pub(super) const QCLASS_ANY: u16 = 255;

pub(super) const RCODE_NOERROR: u8 = 0;
pub(super) const RCODE_FORMERR: u8 = 1;
pub(super) const RCODE_SERVFAIL: u8 = 2;
pub(super) const RCODE_NXDOMAIN: u8 = 3;
pub(super) const RCODE_NOTIMP: u8 = 4;
pub(super) const RCODE_REFUSED: u8 = 5;

/// Parses an uncompressed RFC 1035 domain name starting at `offset`.
pub(super) fn parse_question_name(
    packet: &[u8],
    mut offset: usize,
) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    // Reserve 1 octet for the terminating 0x00 root label (RFC 1035 §2.3.4 max 255 octets).
    let mut total_len = 1usize;

    loop {
        let len = usize::from(*packet.get(offset)?);
        offset += 1;
        if len == 0 {
            return Some((labels, offset));
        }
        // Reject compression pointers / reserved label types in question section.
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let end = offset.checked_add(len)?;
        let label_bytes = packet.get(offset..end)?;
        total_len = total_len.checked_add(len + 1)?;
        if total_len > 255 || labels.len() >= 127 {
            return None;
        }
        let label = std::str::from_utf8(label_bytes).ok()?.to_ascii_lowercase();
        labels.push(label);
        offset = end;
    }
}

fn parse_strict_octet(s: &str) -> Option<u8> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

pub(super) fn parse_in_addr_arpa(labels: &[String]) -> Option<Ipv4Addr> {
    let [d, c, b, a, in_addr, arpa] = labels else {
        return None;
    };
    if in_addr != "in-addr" || arpa != "arpa" {
        return None;
    }
    Some(Ipv4Addr::new(
        parse_strict_octet(a)?,
        parse_strict_octet(b)?,
        parse_strict_octet(c)?,
        parse_strict_octet(d)?,
    ))
}

pub(super) fn has_edns_opt(additional: &[u8]) -> bool {
    additional.len() >= 11
        && additional.first() == Some(&0)
        && additional.get(1..3) == Some(&QTYPE_OPT.to_be_bytes())
}

fn append_edns_opt(out: &mut Vec<u8>) {
    // Root name (0x00), TYPE=OPT(41), CLASS=UDP payload size(1232), TTL=0, RDLEN=0.
    out.push(0);
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_ADVERTISED_UDP_BYTES.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn append_negative_soa(out: &mut Vec<u8>, tld: &str) -> bool {
    if !is_valid_dns_label(tld) {
        return false;
    }
    let tld_bytes = tld.as_bytes();
    let mut rdata = Vec::with_capacity(64);
    if !encode_dns_name(&mut rdata, "ns", tld) {
        return false;
    }
    if !encode_dns_name(&mut rdata, "hostmaster", tld) {
        return false;
    }
    // SERIAL=1, REFRESH=300, RETRY=60, EXPIRE=3600, MINIMUM=DNS_TTL_SECS
    for val in [1u32, 300, 60, 3600, DNS_TTL_SECS] {
        rdata.extend_from_slice(&val.to_be_bytes());
    }
    out.push(tld_bytes.len() as u8);
    out.extend_from_slice(tld_bytes);
    out.push(0);
    out.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    true
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && !bytes.starts_with(b"-")
        && !bytes.ends_with(b"-")
}

pub(super) fn encode_dns_name(out: &mut Vec<u8>, host: &str, tld: &str) -> bool {
    if !is_valid_dns_label(tld) {
        return false;
    }
    let start_len = out.len();
    let mut wire_len = 1usize; // terminating 0x00 root label
    for label in host.split('.').chain(std::iter::once(tld)) {
        if !is_valid_dns_label(label) {
            out.truncate(start_len);
            return false;
        }
        wire_len = wire_len.saturating_add(1 + label.len());
        if wire_len > 255 {
            out.truncate(start_len);
            return false;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    true
}

struct DnsHeader {
    id: [u8; 2],
    opcode: u8,
    rd: bool,
    aa: bool,
    rcode: u8,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

impl DnsHeader {
    fn encode(self) -> [u8; 12] {
        let mut flags: u16 =
            0x8000 | (u16::from(self.opcode & 0x0f) << 11) | u16::from(self.rcode & 0x0f);
        if self.aa {
            flags |= 0x0400;
        }
        if self.rd {
            flags |= 0x0100;
        }
        let mut hdr = [0u8; 12];
        hdr[0..2].copy_from_slice(&self.id);
        hdr[2..4].copy_from_slice(&flags.to_be_bytes());
        hdr[4..6].copy_from_slice(&self.qdcount.to_be_bytes());
        hdr[6..8].copy_from_slice(&self.ancount.to_be_bytes());
        hdr[8..10].copy_from_slice(&self.nscount.to_be_bytes());
        hdr[10..12].copy_from_slice(&self.arcount.to_be_bytes());
        hdr
    }
}

pub(super) fn build_servfail_response(
    id: [u8; 2],
    opcode: u8,
    rd: bool,
    question: &[u8],
    has_edns: bool,
) -> Vec<u8> {
    let qdcount = u16::from(!question.is_empty());
    let include_opt = opcode == OPCODE_QUERY && has_edns;
    let arcount = u16::from(include_opt);
    let mut out = Vec::with_capacity(12 + question.len() + if include_opt { 11 } else { 0 });
    out.extend_from_slice(
        &DnsHeader {
            id,
            opcode,
            rd,
            aa: false,
            rcode: RCODE_SERVFAIL,
            qdcount,
            ancount: 0,
            nscount: 0,
            arcount,
        }
        .encode(),
    );
    out.extend_from_slice(question);
    if include_opt {
        append_edns_opt(&mut out);
    }
    out
}

pub(super) fn build_error_response(
    id: [u8; 2],
    rd: bool,
    aa: bool,
    rcode: u8,
    question: &[u8],
    soa_tld: Option<&str>,
    has_edns: bool,
) -> Vec<u8> {
    let qdcount = u16::from(!question.is_empty());
    let mut soa_buf = Vec::new();
    let nscount = match soa_tld {
        Some(tld) if append_negative_soa(&mut soa_buf, tld) => 1u16,
        _ => 0u16,
    };
    let arcount = u16::from(has_edns);
    let mut out =
        Vec::with_capacity(12 + question.len() + soa_buf.len() + if has_edns { 11 } else { 0 });
    out.extend_from_slice(
        &DnsHeader {
            id,
            opcode: OPCODE_QUERY,
            rd,
            aa,
            rcode,
            qdcount,
            ancount: 0,
            nscount,
            arcount,
        }
        .encode(),
    );
    out.extend_from_slice(question);
    out.extend_from_slice(&soa_buf);
    if has_edns {
        append_edns_opt(&mut out);
    }
    out
}

pub(super) fn build_answer_response(
    id: [u8; 2],
    rd: bool,
    question: &[u8],
    rtype: u16,
    rdata: &[u8],
    has_edns: bool,
) -> Vec<u8> {
    let arcount = u16::from(has_edns);
    let mut out =
        Vec::with_capacity(12 + question.len() + 12 + rdata.len() + if has_edns { 11 } else { 0 });
    out.extend_from_slice(
        &DnsHeader {
            id,
            opcode: OPCODE_QUERY,
            rd,
            aa: true,
            rcode: RCODE_NOERROR,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount,
        }
        .encode(),
    );
    out.extend_from_slice(question);
    // Compressed pointer to QNAME at offset 12 (0xC00C).
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
    let rdlen = u16::try_from(rdata.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(rdata);
    if has_edns {
        append_edns_opt(&mut out);
    }
    out
}
