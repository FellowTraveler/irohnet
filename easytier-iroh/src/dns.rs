//! Signed-bundle authoritative loopback DNS responder (`<name>.mesh`).
//!
//! Serves `A`, `AAAA` (NODATA), and `PTR` records strictly from the verified
//! signed bundle's device table (updated atomically via [`ArcSwap`] on bundle
//! sync). Binds only on loopback addresses and returns `REFUSED` for any name
//! outside the configured mesh TLD so it never acts as a recursive resolver or
//! conflicts with Tailscale MagicDNS.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context as _, ensure};
use arc_swap::ArcSwap;
use cidr::Ipv4Cidr;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::bundle::BundlePayload;

/// Default mesh DNS top-level domain (`<device>.mesh`).
pub const DEFAULT_DNS_TLD: &str = "mesh";

/// Default non-standard loopback port for the local mesh DNS responder.
pub const DEFAULT_DNS_PORT: u16 = 10053;

/// DNS answer TTL in seconds (kept short so bundle updates reflect promptly).
const DNS_TTL_SECS: u32 = 30;

/// Maximum accepted UDP DNS query payload size.
const MAX_UDP_DNS_BYTES: usize = 1232;

const QTYPE_A: u16 = 1;
const QTYPE_SOA: u16 = 6;
const QTYPE_PTR: u16 = 12;
const QTYPE_OPT: u16 = 41;
const QTYPE_ANY: u16 = 255;
const QCLASS_IN: u16 = 1;
const QCLASS_ANY: u16 = 255;

const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

/// Immutable name ↔ IPv4 mapping compiled from a verified signed bundle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsCatalog {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    subnet: Option<Ipv4Cidr>,
}

impl DnsCatalog {
    /// Builds a [`DnsCatalog`] from a verified [`BundlePayload`].
    pub fn from_bundle(payload: &BundlePayload) -> Self {
        let mut by_name = HashMap::with_capacity(payload.devices.len());
        let mut by_ip = HashMap::with_capacity(payload.devices.len());
        for dev in &payload.devices {
            let lower = dev.name.to_ascii_lowercase();
            by_ip.insert(dev.ipv4, lower.clone());
            by_name.insert(lower, dev.ipv4);
        }
        Self {
            by_name,
            by_ip,
            subnet: Some(payload.subnet),
        }
    }

    /// Builds a [`DnsCatalog`] from explicit `(name, ipv4)` pairs (tests / static mode).
    pub fn from_entries(entries: impl IntoIterator<Item = (String, Ipv4Addr)>) -> Self {
        let mut by_name = HashMap::new();
        let mut by_ip = HashMap::new();
        for (name, ip) in entries {
            let lower = name.to_ascii_lowercase();
            by_ip.insert(ip, lower.clone());
            by_name.insert(lower, ip);
        }
        Self {
            by_name,
            by_ip,
            subnet: None,
        }
    }

    pub fn resolve_name(&self, name: &str) -> Option<Ipv4Addr> {
        if let Some(&ip) = self.by_name.get(name) {
            return Some(ip);
        }
        self.by_name.get(&name.to_ascii_lowercase()).copied()
    }

    pub fn contains_subnet_ip(&self, ip: Ipv4Addr) -> bool {
        self.subnet.is_some_and(|cidr| cidr.contains(&ip))
    }

    pub fn resolve_ip(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

/// Shared, lock-free handle to the live [`DnsCatalog`].
#[derive(Debug, Clone)]
pub struct DnsCatalogHandle {
    inner: Arc<ArcSwap<DnsCatalog>>,
}

impl DnsCatalogHandle {
    pub fn new(initial: DnsCatalog) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(initial)),
        }
    }

    pub fn update(&self, next: DnsCatalog) {
        self.inner.store(Arc::new(next));
    }

    pub fn load(&self) -> Arc<DnsCatalog> {
        self.inner.load_full()
    }
}

/// Validates a configured mesh DNS TLD (e.g. `"mesh"`).
pub fn validate_dns_tld(tld: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=32).contains(&tld.len()),
        "dns_tld {tld:?} must be 1..=32 characters"
    );
    ensure!(
        !tld.starts_with('-') && !tld.ends_with('-'),
        "dns_tld {tld:?} must not start or end with '-'"
    );
    ensure!(
        tld.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "dns_tld {tld:?} must contain only lowercase ASCII letters, digits, or '-'"
    );
    Ok(())
}

/// Loopback-only UDP authoritative DNS server for `.<tld>`.
pub struct MeshDnsServer {
    socket: UdpSocket,
    local_addr: SocketAddr,
    tld: String,
    catalog: DnsCatalogHandle,
}

impl MeshDnsServer {
    /// Binds the UDP DNS responder on a loopback [`SocketAddr`].
    pub async fn bind(
        listen_addr: SocketAddr,
        tld: String,
        catalog: DnsCatalogHandle,
    ) -> anyhow::Result<Self> {
        ensure!(
            listen_addr.ip().is_loopback(),
            "refusing non-loopback dns_listen_addr {listen_addr}; mesh DNS must bind loopback only"
        );
        validate_dns_tld(&tld)?;
        let socket = UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind mesh DNS socket on {listen_addr}"))?;
        let local_addr = socket
            .local_addr()
            .context("failed to read bound mesh DNS address")?;
        Ok(Self {
            socket,
            local_addr,
            tld,
            catalog,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn tld(&self) -> &str {
        &self.tld
    }

    /// Spawns the UDP DNS serving loop until `cancel` is triggered.
    pub fn spawn(self, cancel: CancellationToken) {
        tokio::spawn(async move {
            // Allocate +1 byte so datagrams larger than MAX_UDP_DNS_BYTES report len > MAX
            // instead of being silently truncated and answered.
            let mut buf = [0u8; MAX_UDP_DNS_BYTES + 1];
            loop {
                let (len, peer) = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = self.socket.recv_from(&mut buf) => match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "mesh DNS recv_from error");
                            tokio::select! {
                                biased;
                                () = cancel.cancelled() => break,
                                () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                            }
                            continue;
                        }
                    },
                };
                let catalog = self.catalog.load();
                if let Some(reply) = handle_dns_query(&buf[..len], &self.tld, &catalog) {
                    let _ = self.socket.send_to(&reply, peer).await;
                }
            }
        });
    }
}

/// Parses one raw UDP DNS query and builds a wire-format DNS response.
///
/// Returns `None` if the input is too short to contain a DNS header or is
/// already a DNS response (`QR = 1`). Never panics on arbitrary byte input.
pub fn handle_dns_query(packet: &[u8], tld: &str, catalog: &DnsCatalog) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet.len() > MAX_UDP_DNS_BYTES {
        return None;
    }

    let id = [*packet.first()?, *packet.get(1)?];
    let flags = u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]);
    // Ignore DNS response packets (QR bit set).
    if flags & 0x8000 != 0 {
        return None;
    }
    let opcode = (flags >> 11) & 0x0f;
    let rd = flags & 0x0100 != 0;
    let qdcount = u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]);
    let arcount = u16::from_be_bytes([*packet.get(10)?, *packet.get(11)?]);

    if opcode != 0 {
        return Some(build_error_response(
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
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_FORMERR,
            &[],
            None,
            false,
        ));
    }

    let Some((labels, qend)) = parse_question_name(packet, 12) else {
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_FORMERR,
            &[],
            None,
            false,
        ));
    };
    let Some(question) = packet.get(12..qend.checked_add(4)?) else {
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_FORMERR,
            &[],
            None,
            false,
        ));
    };
    let qtype = u16::from_be_bytes([*packet.get(qend)?, *packet.get(qend + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(qend + 2)?, *packet.get(qend + 3)?]);
    let has_edns = arcount > 0 && has_edns_opt(packet.get(qend + 4..).unwrap_or(&[]));

    if qclass != QCLASS_IN && qclass != QCLASS_ANY {
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_REFUSED,
            question,
            None,
            has_edns,
        ));
    }

    // Reverse lookup: <d>.<c>.<b>.<a>.in-addr.arpa.
    if let Some(ip) = parse_in_addr_arpa(&labels) {
        if let Some(name) = catalog.resolve_ip(ip) {
            if qtype == QTYPE_PTR || qtype == QTYPE_ANY {
                let mut rdata = Vec::new();
                if encode_dns_name(&mut rdata, name, tld) {
                    return Some(build_answer_response(
                        id, rd, question, QTYPE_PTR, &rdata, has_edns,
                    ));
                }
                return Some(build_error_response(
                    id,
                    rd,
                    true,
                    RCODE_NOERROR,
                    question,
                    Some(tld),
                    has_edns,
                ));
            }
            return Some(build_error_response(
                id,
                rd,
                true,
                RCODE_NOERROR,
                question,
                Some(tld),
                has_edns,
            ));
        }
        if catalog.contains_subnet_ip(ip) {
            return Some(build_error_response(
                id,
                rd,
                true,
                RCODE_NXDOMAIN,
                question,
                Some(tld),
                has_edns,
            ));
        }
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_REFUSED,
            question,
            None,
            has_edns,
        ));
    }

    // Check if query belongs to our authoritative .<tld> zone.
    let tld_lower = tld.to_ascii_lowercase();
    if labels.last().map(String::as_str) != Some(tld_lower.as_str()) {
        return Some(build_error_response(
            id,
            rd,
            false,
            RCODE_REFUSED,
            question,
            None,
            has_edns,
        ));
    }

    if labels.len() == 1 {
        // Apex query (`mesh.`) -> authoritative NODATA (with SOA in authority section).
        return Some(build_error_response(
            id,
            rd,
            true,
            RCODE_NOERROR,
            question,
            Some(&tld_lower),
            has_edns,
        ));
    }
    let [host, _] = labels.as_slice() else {
        return Some(build_error_response(
            id,
            rd,
            true,
            RCODE_NXDOMAIN,
            question,
            Some(&tld_lower),
            has_edns,
        ));
    };

    let Some(ip) = catalog.resolve_name(host) else {
        return Some(build_error_response(
            id,
            rd,
            true,
            RCODE_NXDOMAIN,
            question,
            Some(&tld_lower),
            has_edns,
        ));
    };

    if qtype == QTYPE_A || qtype == QTYPE_ANY {
        Some(build_answer_response(
            id,
            rd,
            question,
            QTYPE_A,
            &ip.octets(),
            has_edns,
        ))
    } else {
        // Known name, other RR type (e.g. AAAA, HTTPS) -> authoritative NODATA with SOA.
        Some(build_error_response(
            id,
            rd,
            true,
            RCODE_NOERROR,
            question,
            Some(&tld_lower),
            has_edns,
        ))
    }
}

/// Parses an uncompressed RFC 1035 domain name starting at `offset`.
fn parse_question_name(packet: &[u8], mut offset: usize) -> Option<(Vec<String>, usize)> {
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

fn parse_in_addr_arpa(labels: &[String]) -> Option<Ipv4Addr> {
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

fn has_edns_opt(additional: &[u8]) -> bool {
    additional.len() >= 11
        && additional.first() == Some(&0)
        && additional.get(1..3) == Some(&QTYPE_OPT.to_be_bytes())
}

fn append_edns_opt(out: &mut Vec<u8>) {
    // Root name (0x00), TYPE=OPT(41), CLASS=UDP payload size(1232), TTL=0, RDLEN=0.
    out.push(0);
    out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
    out.extend_from_slice(&(MAX_UDP_DNS_BYTES as u16).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn append_negative_soa(out: &mut Vec<u8>, tld: &str) -> bool {
    if !is_valid_dns_label(tld) {
        return false;
    }
    let tld_bytes = tld.as_bytes();
    let mut rdata = Vec::with_capacity(64);
    // MNAME: ns.<tld>.
    if !encode_dns_name(&mut rdata, "ns", tld) {
        return false;
    }
    // RNAME: hostmaster.<tld>.
    if !encode_dns_name(&mut rdata, "hostmaster", tld) {
        return false;
    }
    // SERIAL=1, REFRESH=300, RETRY=60, EXPIRE=3600, MINIMUM=DNS_TTL_SECS
    for val in [1u32, 300, 60, 3600, DNS_TTL_SECS] {
        rdata.extend_from_slice(&val.to_be_bytes());
    }
    // Owner: <tld>.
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

fn encode_dns_name(out: &mut Vec<u8>, host: &str, tld: &str) -> bool {
    if !is_valid_dns_label(host) || !is_valid_dns_label(tld) {
        return false;
    }
    for label in [host, tld] {
        let bytes = label.as_bytes();
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    true
}

struct DnsHeader {
    id: [u8; 2],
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
        let mut flags: u16 = 0x8000 | u16::from(self.rcode & 0x0f);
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

fn build_error_response(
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

fn build_answer_response(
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

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;
