//! Signed-bundle authoritative loopback DNS responder (`<name>.mesh`) with
//! conditional subdomain & reverse-zone forwarding (UDP + TCP).
//!
//! Serves `A`, `AAAA` (NODATA), and `PTR` records strictly from the verified
//! signed bundle's device table (updated atomically via [`ArcSwap`] on bundle
//! sync). Delegated zones (`[[dns.delegations]]`) forward raw wire DNS queries
//! and RFC 2136 dynamic updates over UDP/TCP to enrolled mesh peers. Binds only
//! on loopback or the local mesh TUN IPv4 and returns `REFUSED` for non-mesh,
//! non-delegated names so it never acts as a general recursive resolver.

mod catalog;
mod forward;
mod handler;
mod wire;

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context as _, ensure};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

pub use self::{
    catalog::{CompiledDelegation, DnsCatalog, DnsCatalogHandle, validate_dns_tld},
    forward::DnsForwardPolicy,
    handler::handle_dns_query,
};
use self::{
    forward::{
        MAX_CONCURRENT_FORWARD_TASKS, MAX_CONCURRENT_TCP_CONNS, forward_udp, serve_tcp_connection,
    },
    handler::{DnsAction, classify_dns_packet},
    wire::MAX_UDP_DNS_BYTES,
};

/// Default mesh DNS top-level domain (`<device>.mesh`).
pub const DEFAULT_DNS_TLD: &str = "mesh";

/// Default non-standard loopback port for the local mesh DNS responder.
pub const DEFAULT_DNS_PORT: u16 = 10053;

/// Loopback/TUN-only UDP + TCP authoritative DNS server for `.<tld>` and delegated zones.
pub struct MeshDnsServer {
    udp_socket: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    local_addr: SocketAddr,
    tld: String,
    catalog: DnsCatalogHandle,
    forward_policy: Option<DnsForwardPolicy>,
}

impl MeshDnsServer {
    /// Binds UDP and TCP DNS responders on a loopback [`SocketAddr`].
    pub async fn bind(
        listen_addr: SocketAddr,
        tld: String,
        catalog: DnsCatalogHandle,
    ) -> anyhow::Result<Self> {
        Self::bind_with_allowed_ip(listen_addr, None, tld, catalog).await
    }

    /// Binds UDP and TCP DNS responders on loopback or the node's own local mesh TUN IPv4.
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
        let (udp_socket, tcp_listener, local_addr) = bind_udp_and_tcp(listen_addr).await?;
        Ok(Self {
            udp_socket: Arc::new(udp_socket),
            tcp_listener,
            local_addr,
            tld,
            catalog,
            forward_policy: None,
        })
    }

    /// Attaches a policy and outbound-binding guard for delegated zone forwarding.
    pub fn with_forward_policy(mut self, policy: DnsForwardPolicy) -> Self {
        self.forward_policy = Some(policy);
        self
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn tld(&self) -> &str {
        &self.tld
    }

    /// Spawns the UDP and TCP DNS serving loops until `cancel` is triggered.
    pub fn spawn(self, cancel: CancellationToken) {
        spawn_udp_loop(
            self.udp_socket,
            self.local_addr,
            self.tld.clone(),
            self.catalog.clone(),
            self.forward_policy.clone(),
            cancel.clone(),
        );
        spawn_tcp_loop(
            self.tcp_listener,
            self.local_addr,
            self.tld,
            self.catalog,
            self.forward_policy,
            cancel,
        );
    }
}

pub(crate) async fn bind_udp_and_tcp(
    listen_addr: SocketAddr,
) -> anyhow::Result<(UdpSocket, TcpListener, SocketAddr)> {
    let attempts = if listen_addr.port() == 0 { 16 } else { 1 };
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..attempts {
        // Bind TCP first when asking for an ephemeral port: on Windows, Hyper-V /
        // WinNAT excludes TCP port ranges that UDP port 0 can still allocate,
        // causing a follow-up TcpListener::bind on the same port to fail with
        // WSAEACCES (PermissionDenied).
        let tcp = TcpListener::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind mesh DNS TCP listener on {listen_addr}"))?;
        let local_addr = tcp
            .local_addr()
            .context("failed to read bound mesh DNS address")?;
        match UdpSocket::bind(local_addr).await {
            Ok(udp) => return Ok((udp, tcp, local_addr)),
            Err(err)
                if listen_addr.port() == 0
                    && matches!(
                        err.kind(),
                        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                    ) =>
            {
                last_err = Some(err.into());
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to bind mesh DNS UDP socket on {local_addr}")
                });
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow::anyhow!("failed to bind matching UDP+TCP mesh DNS ports on {listen_addr}")
    }))
}

fn spawn_udp_loop(
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    tld: String,
    catalog: DnsCatalogHandle,
    forward_policy: Option<DnsForwardPolicy>,
    cancel: CancellationToken,
) {
    let forward_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_FORWARD_TASKS));
    tokio::spawn(async move {
        // Allocate +1 byte so datagrams larger than MAX_UDP_DNS_BYTES report len > MAX
        // instead of being silently truncated and answered.
        let mut buf = vec![0u8; MAX_UDP_DNS_BYTES + 1];
        loop {
            let (len, peer) = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = socket.recv_from(&mut buf) => match res {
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
            let snapshot = catalog.load();
            match classify_dns_packet(&buf[..len], &tld, &snapshot, MAX_UDP_DNS_BYTES) {
                DnsAction::Drop => {}
                DnsAction::LocalReply(reply) => {
                    let _ = socket.send_to(&reply, peer).await;
                }
                DnsAction::Forward {
                    upstreams,
                    servfail_reply,
                } => {
                    dispatch_udp_forward(
                        &socket,
                        &forward_sem,
                        buf[..len].to_vec(),
                        upstreams,
                        servfail_reply,
                        local_addr,
                        peer,
                        forward_policy.clone(),
                    )
                    .await;
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_udp_forward(
    socket: &Arc<UdpSocket>,
    forward_sem: &Arc<Semaphore>,
    packet: Vec<u8>,
    upstreams: Vec<SocketAddr>,
    servfail_reply: Vec<u8>,
    local_addr: SocketAddr,
    peer: SocketAddr,
    forward_policy: Option<DnsForwardPolicy>,
) {
    let Ok(permit) = forward_sem.clone().try_acquire_owned() else {
        let _ = socket.send_to(&servfail_reply, peer).await;
        return;
    };
    let sock = Arc::clone(socket);
    tokio::spawn(async move {
        let _permit = permit;
        let reply = forward_udp(
            &packet,
            &upstreams,
            local_addr,
            peer,
            forward_policy.as_ref(),
        )
        .await
        .unwrap_or(servfail_reply);
        let _ = sock.send_to(&reply, peer).await;
    });
}

fn spawn_tcp_loop(
    listener: TcpListener,
    local_addr: SocketAddr,
    tld: String,
    catalog: DnsCatalogHandle,
    forward_policy: Option<DnsForwardPolicy>,
    cancel: CancellationToken,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CONNS));
    tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(%err, "mesh DNS TCP accept error");
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            () = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                        }
                        continue;
                    }
                },
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let tld_clone = tld.clone();
            let catalog_clone = catalog.clone();
            let policy_clone = forward_policy.clone();
            let cancel_clone = cancel.clone();
            tokio::spawn(async move {
                let _permit = permit;
                serve_tcp_connection(
                    stream,
                    peer,
                    local_addr,
                    tld_clone,
                    catalog_clone,
                    policy_clone,
                    cancel_clone,
                )
                .await;
            });
        }
    });
}

#[cfg(test)]
#[path = "../dns_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../dns_delegation_tests.rs"]
mod delegation_tests;
