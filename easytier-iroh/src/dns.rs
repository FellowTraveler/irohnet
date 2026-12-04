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
const QTYPE_PTR: u16 = 12;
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
        Self { by_name, by_ip }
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
        Self { by_name, by_ip }
    }

    pub fn resolve_name(&self, name: &str) -> Option<Ipv4Addr> {
        self.by_name.get(&name.to_ascii_lowercase()).copied()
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

    let id = [packet[0], packet[1]];
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // Ignore DNS response packets (QR bit set).
    if flags & 0x8000 != 0 {
        return None;
    }
    let opcode = (flags >> 11) & 0x0f;
    let rd = flags & 0x0100 != 0;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);

    if opcode != 0 {
        return Some(build_error_response(id, rd, false, RCODE_NOTIMP, &[]));
    }
    if qdcount != 1 {
        return Some(build_error_response(id, rd, false, RCODE_FORMERR, &[]));
    }

    let Some((labels, qend)) = parse_question_name(packet, 12) else {
        return Some(build_error_response(id, rd, false, RCODE_FORMERR, &[]));
    };
    if qend + 4 > packet.len() {
        return Some(build_error_response(id, rd, false, RCODE_FORMERR, &[]));
    }
    let question = &packet[12..qend + 4];
    let qtype = u16::from_be_bytes([packet[qend], packet[qend + 1]]);
    let qclass = u16::from_be_bytes([packet[qend + 2], packet[qend + 3]]);

    if qclass != QCLASS_IN && qclass != QCLASS_ANY {
        return Some(build_error_response(id, rd, false, RCODE_REFUSED, question));
    }

    // Reverse lookup: <d>.<c>.<b>.<a>.in-addr.arpa.
    if let Some(ip) = parse_in_addr_arpa(&labels) {
        if let Some(name) = catalog.resolve_ip(ip) {
            if qtype == QTYPE_PTR || qtype == QTYPE_ANY {
                let mut rdata = Vec::new();
                if encode_dns_name(&mut rdata, name, tld) {
                    return Some(build_answer_response(id, rd, question, QTYPE_PTR, &rdata));
                }
                return Some(build_error_response(id, rd, true, RCODE_NOERROR, question));
            }
            return Some(build_error_response(id, rd, true, RCODE_NOERROR, question));
        }
        return Some(build_error_response(id, rd, false, RCODE_REFUSED, question));
    }

    // Check if query belongs to our authoritative .<tld> zone.
    let tld_lower = tld.to_ascii_lowercase();
    if labels.last().map(String::as_str) != Some(tld_lower.as_str()) {
        return Some(build_error_response(id, rd, false, RCODE_REFUSED, question));
    }

    if labels.len() == 1 {
        // Apex query (`mesh.`) → authoritative NODATA.
        return Some(build_error_response(id, rd, true, RCODE_NOERROR, question));
    }
    if labels.len() > 2 {
        return Some(build_error_response(id, rd, true, RCODE_NXDOMAIN, question));
    }

    let Some(ip) = catalog.resolve_name(&labels[0]) else {
        return Some(build_error_response(id, rd, true, RCODE_NXDOMAIN, question));
    };

    if qtype == QTYPE_A || qtype == QTYPE_ANY {
        Some(build_answer_response(
            id,
            rd,
            question,
            QTYPE_A,
            &ip.octets(),
        ))
    } else {
        // Known name, other RR type (e.g. AAAA, HTTPS) → authoritative NODATA.
        Some(build_error_response(id, rd, true, RCODE_NOERROR, question))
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
    if labels.len() != 6 || labels[4] != "in-addr" || labels[5] != "arpa" {
        return None;
    }
    let d = parse_strict_octet(&labels[0])?;
    let c = parse_strict_octet(&labels[1])?;
    let b = parse_strict_octet(&labels[2])?;
    let a = parse_strict_octet(&labels[3])?;
    Some(Ipv4Addr::new(a, b, c, d))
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

fn build_header(
    id: [u8; 2],
    rd: bool,
    aa: bool,
    rcode: u8,
    qdcount: u16,
    ancount: u16,
) -> [u8; 12] {
    let mut flags: u16 = 0x8000 | u16::from(rcode & 0x0f);
    if aa {
        flags |= 0x0400;
    }
    if rd {
        flags |= 0x0100;
    }
    let mut hdr = [0u8; 12];
    hdr[0..2].copy_from_slice(&id);
    hdr[2..4].copy_from_slice(&flags.to_be_bytes());
    hdr[4..6].copy_from_slice(&qdcount.to_be_bytes());
    hdr[6..8].copy_from_slice(&ancount.to_be_bytes());
    hdr
}

fn build_error_response(id: [u8; 2], rd: bool, aa: bool, rcode: u8, question: &[u8]) -> Vec<u8> {
    let qdcount = u16::from(!question.is_empty());
    let mut out = Vec::with_capacity(12 + question.len());
    out.extend_from_slice(&build_header(id, rd, aa, rcode, qdcount, 0));
    out.extend_from_slice(question);
    out
}

fn build_answer_response(
    id: [u8; 2],
    rd: bool,
    question: &[u8],
    rtype: u16,
    rdata: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + question.len() + 12 + rdata.len());
    out.extend_from_slice(&build_header(id, rd, true, RCODE_NOERROR, 1, 1));
    out.extend_from_slice(question);
    // Compressed pointer to QNAME at offset 12 (0xC00C).
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
    let rdlen = u16::try_from(rdata.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;
