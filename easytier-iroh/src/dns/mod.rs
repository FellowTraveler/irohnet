//! Signed-bundle authoritative loopback DNS responder (`<name>.mesh`).
//!
//! Serves `A`, `AAAA` (NODATA), and `PTR` records strictly from the verified
//! signed bundle's device table (updated atomically via [`ArcSwap`] on bundle
//! sync). Binds only on loopback addresses and returns `REFUSED` for any name
//! outside the configured mesh TLD so it never acts as a recursive resolver or
//! conflicts with Tailscale MagicDNS.

mod wire;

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

use self::wire::{
    MAX_UDP_DNS_BYTES, QCLASS_ANY, QCLASS_IN, QTYPE_A, QTYPE_ANY, QTYPE_PTR, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, build_answer_response,
    build_error_response, encode_dns_name, has_edns_opt, parse_in_addr_arpa, parse_question_name,
};
use crate::bundle::BundlePayload;

/// Default mesh DNS top-level domain (`<device>.mesh`).
pub const DEFAULT_DNS_TLD: &str = "mesh";

/// Default non-standard loopback port for the local mesh DNS responder.
pub const DEFAULT_DNS_PORT: u16 = 10053;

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

    if let Some(ip) = parse_in_addr_arpa(&labels) {
        return Some(answer_reverse(
            id, rd, question, qtype, ip, tld, catalog, has_edns,
        ));
    }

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

#[cfg(test)]
#[path = "../dns_tests.rs"]
mod tests;
