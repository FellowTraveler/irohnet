//! Bounded UDP/TCP DNS forwarder and RFC 1035 TCP listener handler for delegated zones.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use iroh::EndpointId;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpSocket, TcpStream, UdpSocket},
};
use tokio_util::sync::CancellationToken;

use super::{
    DnsAction, DnsCatalogHandle, classify_dns_packet,
    wire::{MAX_UDP_DNS_BYTES, RCODE_SERVFAIL},
};
use crate::{guard::MeshGuard, policy::IpProto};

/// Policy and outbound-socket binding controls for delegated DNS forwarding.
#[derive(Clone)]
pub struct DnsForwardPolicy {
    pub local_id: EndpointId,
    /// Local host virtual IPv4 addresses (primary + any co-hosted identities).
    pub local_vips: Vec<Ipv4Addr>,
    /// Mesh TUN source IPv4 bound on outbound forward sockets when forwarding
    /// to non-loopback upstreams so delegated queries never escape the TUN.
    pub outbound_bind_ip: Option<Ipv4Addr>,
    pub guard: Option<Arc<MeshGuard>>,
    pub no_tun: bool,
}

impl DnsForwardPolicy {
    pub(super) fn filter_upstreams(
        &self,
        client: SocketAddr,
        upstreams: &[SocketAddr],
        proto: IpProto,
    ) -> Vec<SocketAddr> {
        let is_local = client.ip().is_loopback()
            || matches!(client.ip(), IpAddr::V4(ip) if self.local_vips.contains(&ip));
        let mut allowed = Vec::with_capacity(upstreams.len());
        for &upstream in upstreams {
            if self.no_tun && !upstream.ip().is_loopback() {
                continue;
            }
            if is_local {
                allowed.push(upstream);
                continue;
            }
            if self.remote_client_allowed(client, upstream, proto) {
                allowed.push(upstream);
            }
        }
        allowed
    }

    fn remote_client_allowed(
        &self,
        client: SocketAddr,
        upstream: SocketAddr,
        proto: IpProto,
    ) -> bool {
        let Some(ref guard) = self.guard else {
            return false;
        };
        let policy = guard.policy();
        if policy.is_expired() {
            return false;
        }
        let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (client.ip(), upstream.ip()) else {
            return false;
        };
        let (Some(src_id), Some(dst_id)) = (policy.owner_of_ip(src_ip), policy.owner_of_ip(dst_ip))
        else {
            return false;
        };
        policy.allows(src_id, dst_id, proto, Some(upstream.port()))
    }

    pub(super) fn outbound_bind_addr(&self, upstream: SocketAddr) -> SocketAddr {
        if !upstream.ip().is_loopback()
            && upstream.is_ipv4()
            && let Some(vip) = self.outbound_bind_ip
        {
            return SocketAddr::new(IpAddr::V4(vip), 0);
        }
        bind_addr_for(upstream)
    }
}

/// Per-upstream timeout when forwarding a delegated DNS query or RFC 2136 update.
pub(super) const FORWARD_TIMEOUT: Duration = Duration::from_secs(2);

/// Idle/read/write timeout on a local TCP DNS client connection.
pub(super) const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum concurrent in-flight UDP forwarding tasks.
pub(super) const MAX_CONCURRENT_FORWARD_TASKS: usize = 64;

/// Maximum concurrent local TCP DNS connections.
pub(super) const MAX_CONCURRENT_TCP_CONNS: usize = 64;

/// Maximum RFC 1035 TCP DNS message payload (16-bit length prefix).
pub(super) const MAX_TCP_DNS_BYTES: usize = u16::MAX as usize;

/// Maximum sequential DNS messages served on one reused TCP connection (RFC 7766).
const MAX_TCP_QUERIES_PER_CONN: usize = 32;

fn bind_addr_for(upstream: SocketAddr) -> SocketAddr {
    match upstream.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(ip) if ip.is_loopback() => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn is_valid_upstream_reply(req: &[u8], resp: &[u8]) -> bool {
    let Some((&r0, &r1)) = req.first().zip(req.get(1)) else {
        return false;
    };
    resp.len() >= 12
        && resp.first() == Some(&r0)
        && resp.get(1) == Some(&r1)
        && resp.get(2).is_some_and(|&b| b & 0x80 != 0)
}

fn is_servfail(resp: &[u8]) -> bool {
    resp.get(3).is_some_and(|&b| (b & 0x0f) == RCODE_SERVFAIL)
}

/// Forwards raw DNS wire bytes over UDP to ordered `upstreams`, skipping self-loops
/// and failing over across replicas on timeout, I/O error, or `SERVFAIL`.
pub(super) async fn forward_udp(
    packet: &[u8],
    upstreams: &[SocketAddr],
    local_listen: SocketAddr,
    client_addr: SocketAddr,
    forward_policy: Option<&DnsForwardPolicy>,
) -> Option<Vec<u8>> {
    let filtered;
    let targets: &[SocketAddr] = if let Some(policy) = forward_policy {
        filtered = policy.filter_upstreams(client_addr, upstreams, IpProto::Udp);
        &filtered
    } else {
        upstreams
    };
    let mut fallback_servfail: Option<Vec<u8>> = None;
    for &upstream in targets {
        if upstream == local_listen {
            tracing::warn!(%upstream, "skipping DNS forward target equal to local dns_listen_addr");
            continue;
        }
        let bind_addr = forward_policy
            .map(|p| p.outbound_bind_addr(upstream))
            .unwrap_or_else(|| bind_addr_for(upstream));
        match forward_udp_once(packet, upstream, bind_addr).await {
            Some(reply) if !is_servfail(&reply) => return Some(reply),
            Some(reply) if fallback_servfail.is_none() => {
                fallback_servfail = Some(reply);
            }
            Some(_) | None => {}
        }
    }
    fallback_servfail
}

async fn forward_udp_once(
    packet: &[u8],
    upstream: SocketAddr,
    bind_addr: SocketAddr,
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(upstream).await.ok()?;
    sock.send(packet).await.ok()?;
    let mut buf = vec![0u8; MAX_UDP_DNS_BYTES];
    let len = tokio::time::timeout(FORWARD_TIMEOUT, sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(len);
    if is_valid_upstream_reply(packet, &buf) {
        Some(buf)
    } else {
        tracing::debug!(%upstream, len, "ignoring mismatched UDP DNS reply from upstream");
        None
    }
}

/// Forwards raw DNS wire bytes over RFC 1035 TCP framing to ordered `upstreams`.
pub(super) async fn forward_tcp(
    packet: &[u8],
    upstreams: &[SocketAddr],
    local_listen: SocketAddr,
    client_addr: SocketAddr,
    forward_policy: Option<&DnsForwardPolicy>,
) -> Option<Vec<u8>> {
    let filtered;
    let targets: &[SocketAddr] = if let Some(policy) = forward_policy {
        filtered = policy.filter_upstreams(client_addr, upstreams, IpProto::Tcp);
        &filtered
    } else {
        upstreams
    };
    let mut fallback_servfail: Option<Vec<u8>> = None;
    for &upstream in targets {
        if upstream == local_listen {
            tracing::warn!(%upstream, "skipping DNS forward target equal to local dns_listen_addr");
            continue;
        }
        let bind_addr = forward_policy
            .map(|p| p.outbound_bind_addr(upstream))
            .unwrap_or_else(|| bind_addr_for(upstream));
        match forward_tcp_once(packet, upstream, bind_addr).await {
            Some(reply) if !is_servfail(&reply) => return Some(reply),
            Some(reply) if fallback_servfail.is_none() => {
                fallback_servfail = Some(reply);
            }
            Some(_) | None => {}
        }
    }
    fallback_servfail
}

async fn connect_tcp_upstream(
    upstream: SocketAddr,
    bind_addr: SocketAddr,
) -> io::Result<TcpStream> {
    if bind_addr.ip().is_unspecified() {
        return TcpStream::connect(upstream).await;
    }
    let socket = match upstream {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.bind(bind_addr)?;
    socket.connect(upstream).await
}

async fn forward_tcp_once(
    packet: &[u8],
    upstream: SocketAddr,
    bind_addr: SocketAddr,
) -> Option<Vec<u8>> {
    let result = tokio::time::timeout(FORWARD_TIMEOUT, async {
        let mut stream = connect_tcp_upstream(upstream, bind_addr).await?;
        write_tcp_message(&mut stream, packet).await?;
        read_tcp_message(&mut stream).await
    })
    .await
    .ok()?
    .ok()??;
    if is_valid_upstream_reply(packet, &result) {
        Some(result)
    } else {
        tracing::debug!(%upstream, len = result.len(), "ignoring mismatched TCP DNS reply from upstream");
        None
    }
}

/// Serves RFC 1035 2-byte length-prefixed DNS requests on one local TCP connection.
pub(super) async fn serve_tcp_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    tld: String,
    catalog: DnsCatalogHandle,
    forward_policy: Option<DnsForwardPolicy>,
    cancel: CancellationToken,
) {
    for _ in 0..MAX_TCP_QUERIES_PER_CONN {
        let read_res = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            res = tokio::time::timeout(TCP_IO_TIMEOUT, read_tcp_message(&mut stream)) => res,
        };
        let Some(packet) = (match read_res {
            Ok(Ok(Some(pkt))) => Some(pkt),
            _ => None,
        }) else {
            return;
        };

        let snapshot = catalog.load();
        let reply = match classify_dns_packet(&packet, &tld, &snapshot, MAX_TCP_DNS_BYTES) {
            DnsAction::Drop => return,
            DnsAction::LocalReply(bytes) => bytes,
            DnsAction::Forward {
                upstreams,
                servfail_reply,
            } => forward_tcp(
                &packet,
                &upstreams,
                local_addr,
                peer_addr,
                forward_policy.as_ref(),
            )
            .await
            .unwrap_or(servfail_reply),
        };
        let write_ok = tokio::time::timeout(TCP_IO_TIMEOUT, write_tcp_message(&mut stream, &reply))
            .await
            .is_ok_and(|res| res.is_ok());
        if !write_ok {
            return;
        }
    }
}

pub(super) async fn read_tcp_message(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let msg_len = usize::from(u16::from_be_bytes(len_buf));
    if msg_len < 12 {
        return Ok(None);
    }
    let mut buf = vec![0u8; msg_len];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

pub(super) async fn write_tcp_message(stream: &mut TcpStream, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS TCP message > 65535B"))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(msg).await?;
    stream.flush().await
}
