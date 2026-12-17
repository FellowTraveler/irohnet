//! Signed-bundle authoritative loopback DNS responder (`<name>.mesh`).
//!
//! Serves `A`, `AAAA` (NODATA), and `PTR` records strictly from the verified
//! signed bundle's device table (updated atomically via [`ArcSwap`] on bundle
//! sync). Binds only on loopback addresses and returns `REFUSED` for any name
//! outside the configured mesh TLD so it never acts as a recursive resolver or
//! conflicts with Tailscale MagicDNS.

mod catalog;
mod wire;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Context as _, ensure};
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

pub use self::catalog::{DnsCatalog, DnsCatalogHandle, validate_dns_tld};
use self::wire::{
    MAX_UDP_DNS_BYTES, QCLASS_ANY, QCLASS_IN, QTYPE_A, QTYPE_ANY, QTYPE_PTR, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, build_answer_response,
    build_error_response, encode_dns_name, has_edns_opt, parse_in_addr_arpa, parse_question_name,
};

/// Default mesh DNS top-level domain (`<device>.mesh`).
pub const DEFAULT_DNS_TLD: &str = "mesh";

/// Default non-standard loopback port for the local mesh DNS responder.
pub const DEFAULT_DNS_PORT: u16 = 10053;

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
        Self::bind_with_allowed_ip(listen_addr, None, tld, catalog).await
    }

    /// Binds the UDP DNS responder on loopback or the node's own local mesh TUN IPv4.
    pub async fn bind_with_allowed_ip(
        listen_addr: SocketAddr,
        allowed_local_ipv4: Option<Ipv4Addr>,
        tld: String,
        catalog: DnsCatalogHandle,
    ) -> anyhow::Result<Self> {
        let ip = listen_addr.ip();
        let allowed =
            ip.is_loopback() || allowed_local_ipv4.is_some_and(|vip| ip == IpAddr::V4(vip));
        ensure!(
            allowed,
            "refusing dns_listen_addr {listen_addr}; mesh DNS must bind loopback or local virtual_ipv4 only"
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
    let host = labels[..labels.len() - 1].join(".");
    let Some(ip) = catalog.resolve_name(&host) else {
        let rcode = if catalog.is_empty_non_terminal(&host) {
            RCODE_NOERROR
        } else {
            RCODE_NXDOMAIN
        };
        return Some(build_error_response(
            id,
            rd,
            true,
            rcode,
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
