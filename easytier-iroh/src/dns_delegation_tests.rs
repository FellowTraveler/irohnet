use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use super::{
    forward::{read_tcp_message, write_tcp_message},
    wire::{
        OPCODE_UPDATE, QCLASS_IN, QTYPE_A, QTYPE_PTR, RCODE_NOERROR, RCODE_NOTIMP, RCODE_REFUSED,
        RCODE_SERVFAIL,
    },
    *,
};

fn build_dns_packet(id: u16, opcode: u8, name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = ((u16::from(opcode) & 0x0f) << 11) | 0x0100;
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT / ZOCOUNT = 1
    pkt.extend_from_slice(&[0u8; 6]);
    for label in name.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

fn rcode(resp: &[u8]) -> u8 {
    resp[3] & 0x0f
}

fn opcode(resp: &[u8]) -> u8 {
    (resp[2] >> 3) & 0x0f
}

/// Spawns a mock upstream DNS server (both UDP and TCP on the same loopback port)
/// that replies with `rcode` and appends `payload_tag` (allowing large TCP tests).
async fn spawn_mock_upstream(
    resp_rcode: u8,
    payload_tag: Vec<u8>,
    cancel: CancellationToken,
) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();

    let tag_udp = payload_tag.clone();
    let cancel_udp = cancel.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_DNS_BYTES];
        loop {
            let (n, peer) = tokio::select! {
                biased;
                () = cancel_udp.cancelled() => break,
                res = udp.recv_from(&mut buf) => res.unwrap(),
            };
            let reply = make_mock_reply(&buf[..n], resp_rcode, &tag_udp);
            let _ = udp.send_to(&reply, peer).await;
        }
    });

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = tcp.accept() => res.unwrap(),
            };
            let tag = payload_tag.clone();
            tokio::spawn(async move {
                while let Ok(Some(req)) = read_tcp_message(&mut stream).await {
                    let reply = make_mock_reply(&req, resp_rcode, &tag);
                    if write_tcp_message(&mut stream, &reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    addr
}

fn make_mock_reply(req: &[u8], resp_rcode: u8, tag: &[u8]) -> Vec<u8> {
    let mut out = req.to_vec();
    out[2] |= 0x80; // QR = 1 (response)
    out[3] = (out[3] & 0xf0) | (resp_rcode & 0x0f);
    out.extend_from_slice(tag);
    out
}

async fn tcp_query(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_tcp_message(&mut stream, req).await.unwrap();
    read_tcp_message(&mut stream).await.unwrap().unwrap()
}

#[tokio::test]
async fn tcp_and_udp_local_queries_work_on_same_listen_addr() {
    let catalog = DnsCatalogHandle::new(DnsCatalog::from_entries([(
        "mac-arm".to_owned(),
        "10.77.0.1".parse().unwrap(),
    )]));
    let server = MeshDnsServer::bind("127.0.0.1:0".parse().unwrap(), "mesh".to_owned(), catalog)
        .await
        .unwrap();
    let addr = server.local_addr();
    let cancel = CancellationToken::new();
    server.spawn(cancel.clone());

    // Reuse one TCP connection for multiple local queries (A + PTR).
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_tcp_message(
        &mut stream,
        &build_dns_packet(0x1111, 0, "mac-arm.mesh", QTYPE_A),
    )
    .await
    .unwrap();
    let r1 = read_tcp_message(&mut stream).await.unwrap().unwrap();
    assert_eq!(&r1[0..2], &0x1111u16.to_be_bytes());
    assert_eq!(rcode(&r1), RCODE_NOERROR);
    assert_eq!(&r1[r1.len() - 4..], &[10, 77, 0, 1]);

    write_tcp_message(
        &mut stream,
        &build_dns_packet(0x2222, 0, "1.0.77.10.in-addr.arpa", QTYPE_PTR),
    )
    .await
    .unwrap();
    let r2 = read_tcp_message(&mut stream).await.unwrap().unwrap();
    assert_eq!(&r2[0..2], &0x2222u16.to_be_bytes());
    assert_eq!(rcode(&r2), RCODE_NOERROR);
    assert!(r2.ends_with(b"\x07mac-arm\x04mesh\x00"));

    cancel.cancel();
}

#[tokio::test]
async fn forwards_udp_tcp_srv_large_responses_reverse_and_rfc2136_updates() {
    let cancel = CancellationToken::new();
    let large_tag = vec![0xAB; 1400]; // > 512 bytes to exercise TCP DNSSEC / SRV payloads
    let upstream = spawn_mock_upstream(RCODE_NOERROR, large_tag.clone(), cancel.clone()).await;

    let catalog = DnsCatalogHandle::new(
        DnsCatalog::from_entries([("ipa1.austin".to_owned(), "10.77.0.1".parse().unwrap())])
            .with_delegations(vec![
                CompiledDelegation {
                    zone: "ipa".to_owned(),
                    is_reverse: false,
                    upstreams: vec![upstream],
                },
                CompiledDelegation {
                    zone: "corp.sub".to_owned(),
                    is_reverse: false,
                    upstreams: vec![upstream],
                },
                CompiledDelegation {
                    zone: "77.10.in-addr.arpa".to_owned(),
                    is_reverse: true,
                    upstreams: vec![upstream],
                },
            ]),
    );
    let server = MeshDnsServer::bind("127.0.0.1:0".parse().unwrap(), "mesh".to_owned(), catalog)
        .await
        .unwrap();
    let addr = server.local_addr();
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    server.spawn(cancel.clone());

    // 1. UDP SRV query inside delegated zone (`_kerberos._udp.ipa.mesh`).
    let q_srv = build_dns_packet(0x3001, 0, "_kerberos._udp.ipa.mesh", 33);
    udp_client.send_to(&q_srv, addr).await.unwrap();
    let mut buf = vec![0u8; MAX_UDP_DNS_BYTES];
    let (n, _) = udp_client.recv_from(&mut buf).await.unwrap();
    assert_eq!(rcode(&buf[..n]), RCODE_NOERROR);
    assert!(buf[..n].ends_with(&large_tag));

    // 2. TCP large response (>512 bytes) for delegated zone apex (`ipa.mesh`).
    let q_tcp = build_dns_packet(0x3002, 0, "ipa.mesh", 16); // TXT
    let r_tcp = tcp_query(addr, &q_tcp).await;
    assert_eq!(rcode(&r_tcp), RCODE_NOERROR);
    assert!(r_tcp.len() > 1400);
    assert!(r_tcp.ends_with(&large_tag));

    // 3. RFC 2136 UPDATE (opcode=5) to delegated zone forwards verbatim over TCP & UDP.
    let q_upd = build_dns_packet(0x3003, OPCODE_UPDATE, "ipa.mesh", 6);
    let r_upd = tcp_query(addr, &q_upd).await;
    assert_eq!(opcode(&r_upd), OPCODE_UPDATE);
    assert_eq!(rcode(&r_upd), RCODE_NOERROR);
    assert!(r_upd.ends_with(&large_tag));

    // 4. RFC 2136 UPDATE to non-delegated zone stays NOTIMP locally.
    let q_upd_local = build_dns_packet(0x3004, OPCODE_UPDATE, "ipa1.austin.mesh", 6);
    let r_upd_local = tcp_query(addr, &q_upd_local).await;
    assert_eq!(rcode(&r_upd_local), RCODE_NOTIMP);

    // 5. Multi-label delegation (`corp.sub`): parent `sub.mesh` is RFC 8020 ENT (NOERROR NODATA).
    let q_ent = build_dns_packet(0x3005, 0, "sub.mesh", QTYPE_A);
    let r_ent = tcp_query(addr, &q_ent).await;
    assert_eq!(rcode(&r_ent), RCODE_NOERROR);
    assert_eq!(u16::from_be_bytes([r_ent[6], r_ent[7]]), 0);

    // 6. Delegated reverse zone (`77.10.in-addr.arpa`) overrides local PTR; non-mesh stays REFUSED.
    let q_rev = build_dns_packet(0x3006, 0, "1.0.77.10.in-addr.arpa", QTYPE_PTR);
    let r_rev = tcp_query(addr, &q_rev).await;
    assert_eq!(rcode(&r_rev), RCODE_NOERROR);
    assert!(r_rev.ends_with(&large_tag));

    let q_ext_rev = build_dns_packet(0x3007, 0, "1.1.1.1.in-addr.arpa", QTYPE_PTR);
    let r_ext_rev = tcp_query(addr, &q_ext_rev).await;
    assert_eq!(rcode(&r_ext_rev), RCODE_REFUSED);

    cancel.cancel();
}

#[tokio::test]
async fn delegated_forwarding_fails_over_across_replicas_and_guards_self_loop() {
    let cancel = CancellationToken::new();
    let bad_replica = spawn_mock_upstream(RCODE_SERVFAIL, b"bad".to_vec(), cancel.clone()).await;
    let good_replica =
        spawn_mock_upstream(RCODE_NOERROR, b"replica2-ok".to_vec(), cancel.clone()).await;

    let catalog = DnsCatalogHandle::new(DnsCatalog::from_entries([]));
    let server = MeshDnsServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        "mesh".to_owned(),
        catalog.clone(),
    )
    .await
    .unwrap();
    let listen_addr = server.local_addr();
    server.spawn(cancel.clone());

    // Live hot-reload: install delegation with self-loop + SERVFAIL replica + healthy replica.
    catalog.update(DnsCatalog::from_entries([]).with_delegations(vec![
        CompiledDelegation {
            zone: "ipa".to_owned(),
            is_reverse: false,
            upstreams: vec![listen_addr, bad_replica, good_replica],
        },
        CompiledDelegation {
            zone: "loop".to_owned(),
            is_reverse: false,
            upstreams: vec![listen_addr],
        },
    ]));

    // Both UDP and TCP must skip self-loop, fail over past SERVFAIL replica, and return replica2.
    let q_udp = build_dns_packet(0x4001, 0, "host.ipa.mesh", QTYPE_A);
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client.send_to(&q_udp, listen_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = udp_client.recv_from(&mut buf).await.unwrap();
    assert_eq!(rcode(&buf[..n]), RCODE_NOERROR);
    assert!(buf[..n].ends_with(b"replica2-ok"));

    let q_tcp = build_dns_packet(0x4002, 0, "host.ipa.mesh", QTYPE_A);
    let r_tcp = tcp_query(listen_addr, &q_tcp).await;
    assert_eq!(rcode(&r_tcp), RCODE_NOERROR);
    assert!(r_tcp.ends_with(b"replica2-ok"));

    // Pure self-loop delegation must immediately return SERVFAIL without spinning.
    let q_loop = build_dns_packet(0x4003, 0, "test.loop.mesh", QTYPE_A);
    let r_loop = tcp_query(listen_addr, &q_loop).await;
    assert_eq!(rcode(&r_loop), RCODE_SERVFAIL);

    cancel.cancel();
}

#[test]
fn dns_forward_policy_enforces_mesh_policy_no_tun_and_outbound_vip_binding() {
    use iroh::SecretKey;

    use crate::{
        bundle::{
            BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, PolicyProto, PolicyRuleSpec,
            PolicySpec, PortRange,
        },
        guard::MeshGuard,
        policy::{CompiledPolicy, IpProto},
    };

    let id_local = SecretKey::generate().public();
    let id_allowed_peer = SecretKey::generate().public();
    let id_denied_peer = SecretKey::generate().public();
    let id_dns = SecretKey::generate().public();
    let vip_local: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let vip_allowed: Ipv4Addr = "10.77.0.2".parse().unwrap();
    let vip_denied: Ipv4Addr = "10.77.0.3".parse().unwrap();
    let vip_dns: Ipv4Addr = "10.77.0.10".parse().unwrap();

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "local".to_owned(),
                endpoint_id: id_local,
                ipv4: vip_local,
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "allowed".to_owned(),
                endpoint_id: id_allowed_peer,
                ipv4: vip_allowed,
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "denied".to_owned(),
                endpoint_id: id_denied_peer,
                ipv4: vip_denied,
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "dns1".to_owned(),
                endpoint_id: id_dns,
                ipv4: vip_dns,
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["device:allowed".to_owned()],
                dst: vec!["device:dns1".to_owned()],
                proto: PolicyProto::Udp.into(),
                ports: vec![PortRange::Range { start: 53, end: 53 }],
            }],
        },
        dns: Default::default(),
        expires_at: None,
    };
    let guard = Arc::new(MeshGuard::new(
        id_local,
        Arc::new(CompiledPolicy::compile(&payload).unwrap()),
    ));
    let policy = DnsForwardPolicy {
        local_id: id_local,
        local_vips: vec![vip_local],
        outbound_bind_ip: Some(vip_local),
        guard: Some(guard),
        no_tun: false,
    };
    let upstreams = vec![SocketAddr::new(IpAddr::V4(vip_dns), 53)];

    // Loopback and local TUN IP (Windows NRPT) are allowed.
    assert_eq!(
        policy.filter_upstreams("127.0.0.1:50000".parse().unwrap(), &upstreams, IpProto::Udp),
        upstreams
    );
    assert_eq!(
        policy.filter_upstreams(
            SocketAddr::new(IpAddr::V4(vip_local), 50001),
            &upstreams,
            IpProto::Tcp
        ),
        upstreams
    );
    // Remote peer permitted for UDP/53 is allowed on UDP but denied on TCP.
    assert_eq!(
        policy.filter_upstreams(
            SocketAddr::new(IpAddr::V4(vip_allowed), 50002),
            &upstreams,
            IpProto::Udp
        ),
        upstreams
    );
    assert!(
        policy
            .filter_upstreams(
                SocketAddr::new(IpAddr::V4(vip_allowed), 50002),
                &upstreams,
                IpProto::Tcp
            )
            .is_empty()
    );
    // Remote peer without policy rule cannot pivot through local DNS forwarder.
    assert!(
        policy
            .filter_upstreams(
                SocketAddr::new(IpAddr::V4(vip_denied), 50003),
                &upstreams,
                IpProto::Udp
            )
            .is_empty()
    );
    // Outbound socket binds to local TUN VIP for mesh upstreams.
    assert_eq!(
        policy.outbound_bind_addr(upstreams[0]),
        SocketAddr::new(IpAddr::V4(vip_local), 0)
    );
    // Under no_tun = true, non-loopback forwarding is refused.
    let mut no_tun_policy = policy;
    no_tun_policy.no_tun = true;
    assert!(
        no_tun_policy
            .filter_upstreams("127.0.0.1:50000".parse().unwrap(), &upstreams, IpProto::Udp)
            .is_empty()
    );
}
