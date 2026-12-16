use iroh::SecretKey;

use super::*;
use crate::{
    bundle::{
        BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, PolicyProto, PolicyRuleSpec,
        PolicySpec, PortRange,
    },
    packet_parse::{
        ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_TCP, TCP_FLAG_ACK,
        TCP_FLAG_SYN,
    },
};

fn build_ipv4_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    flags_frag: u16,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45; // v4, ihl=5 (20B)
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_TCP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 (20B)
    pkt[33] = tcp_flags;
    pkt
}

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = crate::packet_parse::IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
    pkt
}

fn build_ipv4_icmp(src: Ipv4Addr, dst: Ipv4Addr, icmp_type: u8, echo_id: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_ICMP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20] = icmp_type;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&echo_id.to_be_bytes());
    pkt
}

fn wrap_zc(ptype: PacketType, payload: &[u8]) -> ZCPacket {
    let mut pkt = ZCPacket::new_with_payload(payload);
    pkt.fill_peer_manager_hdr(1, 2, ptype as u8);
    pkt
}

fn make_pair_guards() -> (EndpointId, EndpointId, MeshGuard, MeshGuard) {
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();
    let bundle = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "a".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "b".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![
                // Only A -> B:22 TCP and A -> B ICMP (strictly unidirectional).
                PolicyRuleSpec {
                    src: vec!["device:a".to_owned()],
                    dst: vec!["device:b".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![PortRange::Range { start: 22, end: 22 }],
                },
                PolicyRuleSpec {
                    src: vec!["device:a".to_owned()],
                    dst: vec!["device:b".to_owned()],
                    proto: PolicyProto::Icmp,
                    ports: Vec::new(),
                },
            ],
        },
    };
    let compiled = Arc::new(CompiledPolicy::compile(&bundle).unwrap());
    let guard_a = MeshGuard::new(id_a, compiled.clone());
    let guard_b = MeshGuard::new(id_b, compiled);
    (id_a, id_b, guard_a, guard_b)
}

#[test]
fn allows_control_types_and_drops_disallowed_or_flagged_packets() {
    let (id_a, id_b, guard_a, _guard_b) = make_pair_guards();

    for ok_type in [
        PacketType::HandShake,
        PacketType::Ping,
        PacketType::Pong,
        PacketType::RpcReq,
        PacketType::RpcResp,
    ] {
        let pkt = wrap_zc(ok_type, b"ctrl");
        assert_eq!(guard_a.check_ingress(id_b, &pkt), GuardDecision::Allow);
    }

    for bad_type in [
        PacketType::Invalid,
        PacketType::KcpSrc,
        PacketType::KcpDst,
        PacketType::QuicSrc,
        PacketType::QuicDst,
        PacketType::ForeignNetworkPacket,
        PacketType::NoiseHandshakeMsg1,
        PacketType::RelayHandshake,
    ] {
        let pkt = wrap_zc(bad_type, b"evil");
        assert_eq!(
            guard_a.check_ingress(id_b, &pkt),
            GuardDecision::Deny(GuardDropReason::DisallowedPacketType)
        );
    }

    // D5: encrypted, compressed, and exit-node flags must all fail closed.
    let ip = build_ipv4_tcp(
        "10.77.0.1".parse().unwrap(),
        "10.77.0.2".parse().unwrap(),
        50000,
        22,
        TCP_FLAG_SYN,
        0,
    );
    let mut enc = wrap_zc(PacketType::Data, &ip);
    enc.mut_peer_manager_header().unwrap().set_encrypted(true);
    assert_eq!(
        guard_a.check_egress(id_b, &enc),
        GuardDecision::Deny(GuardDropReason::ForbiddenFlags)
    );

    let mut comp = wrap_zc(PacketType::Data, &ip);
    comp.mut_peer_manager_header().unwrap().set_compressed(true);
    assert_eq!(
        guard_a.check_egress(id_b, &comp),
        GuardDecision::Deny(GuardDropReason::ForbiddenFlags)
    );

    let mut exit = wrap_zc(PacketType::Data, &ip);
    exit.mut_peer_manager_header().unwrap().set_exit_node(true);
    assert_eq!(
        guard_a.check_egress(id_b, &exit),
        GuardDecision::Deny(GuardDropReason::ForbiddenFlags)
    );

    // Multi-hop forward_counter (> 2) must drop.
    let mut fwd = wrap_zc(PacketType::Data, &ip);
    fwd.mut_peer_manager_header().unwrap().forward_counter = 3;
    assert_eq!(
        guard_a.check_egress(id_b, &fwd),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

    // Unknown peer ID must drop even for control packets.
    let stranger = SecretKey::generate().public();
    let ping = wrap_zc(PacketType::Ping, b"hi");
    assert_eq!(
        guard_a.check_ingress(stranger, &ping),
        GuardDecision::Deny(GuardDropReason::NotAMember)
    );
    let _ = id_a;
}

#[test]
fn enforces_d4_address_binding_fragments_and_stateful_replies() {
    let (id_a, id_b, guard_a, guard_b) = make_pair_guards();
    let ip_a: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_b: Ipv4Addr = "10.77.0.2".parse().unwrap();
    let ip_spoof: Ipv4Addr = "10.77.0.99".parse().unwrap();

    // Spoofed source IP on ingress must be dropped (D4).
    let spoofed = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_spoof, ip_a, 50000, 22, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        guard_a.check_ingress(id_b, &spoofed),
        GuardDecision::Deny(GuardDropReason::AddressSpoof)
    );

    // Fragmented IPv4 packet must be dropped.
    let frag = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_a, ip_b, 50000, 22, TCP_FLAG_SYN, 0x2000),
    );
    assert_eq!(
        guard_a.check_egress(id_b, &frag),
        GuardDecision::Deny(GuardDropReason::FragmentedIp)
    );

    // Denied port (A -> B:80) dropped on both egress and ingress.
    let http = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_a, ip_b, 50000, 80, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        guard_a.check_egress(id_b, &http),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );
    assert_eq!(
        guard_b.check_ingress(id_a, &http),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Unsolicited B -> A reply before A initiates must be denied.
    let syn_ack = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_b, ip_a, 22, 50000, TCP_FLAG_SYN | TCP_FLAG_ACK, 0),
    );
    assert_eq!(
        guard_b.check_egress(id_a, &syn_ack),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );
    assert_eq!(
        guard_a.check_ingress(id_b, &syn_ack),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Allowed A -> B:22 TCP SYN establishes conntrack on both ends.
    let syn = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_a, ip_b, 50000, 22, TCP_FLAG_SYN, 0),
    );
    assert_eq!(guard_a.check_egress(id_b, &syn), GuardDecision::Allow);
    assert_eq!(guard_b.check_ingress(id_a, &syn), GuardDecision::Allow);

    // Now B -> A SYN-ACK reply passes both guards via conntrack!
    assert_eq!(guard_b.check_egress(id_a, &syn_ack), GuardDecision::Allow);
    assert_eq!(guard_a.check_ingress(id_b, &syn_ack), GuardDecision::Allow);

    // Pure SYN from B -> A on the same 5-tuple is STILL denied!
    let reverse_syn = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_b, ip_a, 22, 50000, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        guard_a.check_ingress(id_b, &reverse_syn),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Unidirectional ICMP rule: A -> B Echo Request allowed, B -> A Echo Reply allowed,
    // B -> A Echo Request denied.
    let req = wrap_zc(
        PacketType::Data,
        &build_ipv4_icmp(ip_a, ip_b, ICMP_TYPE_ECHO_REQUEST, 0x1234),
    );
    let rep = wrap_zc(
        PacketType::Data,
        &build_ipv4_icmp(ip_b, ip_a, ICMP_TYPE_ECHO_REPLY, 0x1234),
    );
    let rev_req = wrap_zc(
        PacketType::Data,
        &build_ipv4_icmp(ip_b, ip_a, ICMP_TYPE_ECHO_REQUEST, 0x5678),
    );
    assert_eq!(guard_a.check_egress(id_b, &req), GuardDecision::Allow);
    assert_eq!(guard_b.check_ingress(id_a, &req), GuardDecision::Allow);
    assert_eq!(guard_b.check_egress(id_a, &rep), GuardDecision::Allow);
    assert_eq!(guard_a.check_ingress(id_b, &rep), GuardDecision::Allow);
    assert_eq!(
        guard_b.check_egress(id_a, &rev_req),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );
    assert!(guard_a.stats().total_dropped() >= 4);
}

#[test]
fn parsers_never_panic_on_adversarial_byte_inputs() {
    use bytes::Bytes;

    use crate::{
        bundle::{BundlePayload, PolicySpec, SignedBundle},
        framing::decode_zc_packet,
    };

    let admin_pub = SecretKey::from_bytes(&[7u8; 32]).public();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_byte = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 32) as u8
    };

    for len in 0..=256 {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = next_byte();
        }
        let _ = decode_zc_packet(Bytes::from(buf.clone()));
        let _ = parse_ipv4_packet(&buf);
        let _ = SignedBundle::verify_bytes(&buf, &admin_pub);
        let _ = SignedBundle::parse_unverified(&buf);
        if let Ok(text) = std::str::from_utf8(&buf) {
            let _ = BundlePayload::from_toml_str(text);
            let _ = toml::from_str::<PolicySpec>(text);
        }
    }
}

#[test]
fn enforces_signed_subnet_routes_and_exit_node_grants_fail_closed() {
    let id_client = SecretKey::generate().public();
    let id_router = SecretKey::generate().public();
    let ip_client: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_lan: Ipv4Addr = "198.51.100.10".parse().unwrap();
    let ip_wan: Ipv4Addr = "203.0.113.10".parse().unwrap();

    let bundle = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "client".to_owned(),
                endpoint_id: id_client,
                ipv4: ip_client,
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "router".to_owned(),
                endpoint_id: id_router,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                exit_node: true,
            },
        ],
        policy: PolicySpec {
            rules: vec![
                PolicyRuleSpec {
                    src: vec!["device:client".to_owned()],
                    dst: vec!["cidr:198.51.100.0/24".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![PortRange::Range { start: 80, end: 80 }],
                },
                PolicyRuleSpec {
                    src: vec!["device:client".to_owned()],
                    dst: vec!["exit".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![PortRange::Range {
                        start: 443,
                        end: 443,
                    }],
                },
            ],
        },
    };
    let compiled = Arc::new(CompiledPolicy::compile(&bundle).unwrap());
    let g_client = MeshGuard::new(id_client, compiled.clone());
    let g_router = MeshGuard::new(id_router, compiled);

    // 1. Authorized subnet route (client -> 198.51.100.10:80) + stateful SYN-ACK reply.
    let lan_syn = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_lan, 50001, 80, TCP_FLAG_SYN, 0),
    );
    let lan_reply = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_lan, ip_client, 80, 50001, TCP_FLAG_SYN | TCP_FLAG_ACK, 0),
    );
    // Unsolicited LAN reply before client initiates must fail closed.
    assert_eq!(
        g_client.check_ingress(id_router, &lan_reply),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );
    assert_eq!(
        g_client.check_egress(id_router, &lan_syn),
        GuardDecision::Allow
    );
    assert_eq!(
        g_router.check_ingress(id_client, &lan_syn),
        GuardDecision::Allow
    );
    assert_eq!(
        g_router.check_egress(id_client, &lan_reply),
        GuardDecision::Allow
    );
    assert_eq!(
        g_client.check_ingress(id_router, &lan_reply),
        GuardDecision::Allow
    );

    // Denied port on advertised subnet (22) blocked.
    let lan_ssh = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_lan, 50002, 22, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        g_client.check_egress(id_router, &lan_ssh),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Unadvertised CIDR without EXIT_NODE flag blocked as AddressSpoof.
    let wan_no_exit = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_wan, 50003, 443, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        g_client.check_egress(id_router, &wan_no_exit),
        GuardDecision::Deny(GuardDropReason::AddressSpoof)
    );

    // 2. Authorized exit-node traffic (EXIT_NODE flag + router.exit_node == true) + reply.
    let mut wan_syn = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_wan, 50004, 443, TCP_FLAG_SYN, 0),
    );
    wan_syn
        .mut_peer_manager_header()
        .unwrap()
        .set_exit_node(true);
    let wan_reply = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(
            ip_wan,
            ip_client,
            443,
            50004,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            0,
        ),
    );
    assert_eq!(
        g_client.check_egress(id_router, &wan_syn),
        GuardDecision::Allow
    );
    assert_eq!(
        g_router.check_ingress(id_client, &wan_syn),
        GuardDecision::Allow
    );
    assert_eq!(
        g_router.check_egress(id_client, &wan_reply),
        GuardDecision::Allow
    );
    assert_eq!(
        g_client.check_ingress(id_router, &wan_reply),
        GuardDecision::Allow
    );

    // Router trying to send EXIT_NODE traffic to non-exit client must be rejected!
    let mut bogus_exit = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(
            "10.77.0.2".parse().unwrap(),
            ip_wan,
            50005,
            443,
            TCP_FLAG_SYN,
            0,
        ),
    );
    bogus_exit
        .mut_peer_manager_header()
        .unwrap()
        .set_exit_node(true);
    assert_eq!(
        g_client.check_ingress(id_router, &bogus_exit),
        GuardDecision::Deny(GuardDropReason::ForbiddenFlags)
    );

    // Exit-node SSRF to loopback / cloud metadata / multicast / broadcast must fail closed!
    for forbidden_ip in [
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut ssrf_pkt = wrap_zc(
            PacketType::Data,
            &build_ipv4_tcp(
                ip_client,
                forbidden_ip.parse().unwrap(),
                50010,
                443,
                TCP_FLAG_SYN,
                0,
            ),
        );
        ssrf_pkt
            .mut_peer_manager_header()
            .unwrap()
            .set_exit_node(true);
        assert_eq!(
            g_router.check_ingress(id_client, &ssrf_pkt),
            GuardDecision::Deny(GuardDropReason::AddressSpoof),
            "expected SSRF destination {forbidden_ip} to be dropped"
        );
    }

    // Setting EXIT_NODE flag toward an advertised subnet IP must NOT bypass `cidr:` rules!
    let mut exit_bypass = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_lan, 50011, 443, TCP_FLAG_SYN, 0),
    );
    exit_bypass
        .mut_peer_manager_header()
        .unwrap()
        .set_exit_node(true);
    assert_eq!(
        g_router.check_ingress(id_client, &exit_bypass),
        GuardDecision::Deny(GuardDropReason::AddressSpoof)
    );

    // NO_PROXY flag on Data packets must fail closed!
    let mut no_proxy_pkt = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_lan, 50012, 80, TCP_FLAG_SYN, 0),
    );
    no_proxy_pkt
        .mut_peer_manager_header()
        .unwrap()
        .set_no_proxy(true);
    assert_eq!(
        g_router.check_ingress(id_client, &no_proxy_pkt),
        GuardDecision::Deny(GuardDropReason::ForbiddenFlags)
    );
}

#[test]
fn rejects_control_forwarding_control_flood_ipv4_options_port_zero_and_bad_tcp_flags() {
    use crate::packet_parse::{TCP_FLAG_FIN, TCP_FLAG_RST};

    let (id_a, _id_b, _g_a, g_b) = make_pair_guards();
    let ip_a: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_b: Ipv4Addr = "10.77.0.2".parse().unwrap();

    // Control packet with forward_counter > 2 must be dropped (no multi-hop control relay).
    let mut fwd_rpc = wrap_zc(PacketType::RpcReq, b"rpc-payload");
    fwd_rpc.mut_peer_manager_header().unwrap().forward_counter = 3;
    assert_eq!(
        g_b.check_ingress(id_a, &fwd_rpc),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

    // Port 0 and illegal TCP flag combinations must be dropped as MalformedL4.
    let port_zero = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_a, ip_b, 0, 22, TCP_FLAG_SYN, 0),
    );
    assert_eq!(
        g_b.check_ingress(id_a, &port_zero),
        GuardDecision::Deny(GuardDropReason::MalformedL4)
    );
    for bad_flags in [
        0u8,
        TCP_FLAG_SYN | TCP_FLAG_FIN,
        TCP_FLAG_SYN | TCP_FLAG_RST,
        TCP_FLAG_FIN | TCP_FLAG_RST,
    ] {
        let bad = wrap_zc(
            PacketType::Data,
            &build_ipv4_tcp(ip_a, ip_b, 50000, 22, bad_flags, 0),
        );
        assert_eq!(
            g_b.check_ingress(id_a, &bad),
            GuardDecision::Deny(GuardDropReason::MalformedL4),
            "expected bad TCP flags 0x{bad_flags:02x} to fail closed"
        );
    }

    // IPv4 options (IHL = 6 -> 24 bytes) must be rejected as MalformedIp.
    let mut with_opts = vec![0u8; 44];
    with_opts[0] = 0x46; // v4, ihl=6
    with_opts[2..4].copy_from_slice(&44u16.to_be_bytes());
    with_opts[9] = IP_PROTO_TCP;
    with_opts[12..16].copy_from_slice(&ip_a.octets());
    with_opts[16..20].copy_from_slice(&ip_b.octets());
    with_opts[24..26].copy_from_slice(&50000u16.to_be_bytes());
    with_opts[26..28].copy_from_slice(&22u16.to_be_bytes());
    with_opts[36] = 5 << 4;
    with_opts[37] = TCP_FLAG_SYN;
    let opts_pkt = wrap_zc(PacketType::Data, &with_opts);
    assert_eq!(
        g_b.check_ingress(id_a, &opts_pkt),
        GuardDecision::Deny(GuardDropReason::MalformedIp)
    );

    // Control-plane flood from a single peer must trigger ControlRateLimited.
    let now = std::time::Instant::now();
    let ping_ctrl = wrap_zc(PacketType::Ping, b"p");
    let mut hit_limit = false;
    for _ in 0..600 {
        if g_b.check_packet(id_a, &ping_ctrl, false, now)
            == GuardDecision::Deny(GuardDropReason::ControlRateLimited)
        {
            hit_limit = true;
            break;
        }
    }
    assert!(hit_limit, "expected control-plane flood to hit rate limit");
}

#[test]
fn blocks_zero_forward_counter_rpc_relay_and_exit_ssrf_to_private_and_cgnat() {
    let (id_a, id_b, g_a, g_b) = make_pair_guards();
    let ip_a: Ipv4Addr = "10.77.0.1".parse().unwrap();

    // forward_counter == 0 must be dropped on all packets.
    let mut zero_fc = wrap_zc(PacketType::RpcReq, b"rpc");
    zero_fc.mut_peer_manager_header().unwrap().forward_counter = 0;
    assert_eq!(
        g_b.check_ingress(id_a, &zero_fc),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

    // Learn local EasyTier peer_id via outbound HandShake (peer 42) and verify
    // multi-hop RpcReq forwarding is blocked on BOTH ingress and egress.
    let mut hs = wrap_zc(PacketType::HandShake, b"hs");
    hs.fill_peer_manager_hdr(42, 0, PacketType::HandShake as u8);
    assert_eq!(g_b.check_egress(id_a, &hs), GuardDecision::Allow);

    let mut relay_in = wrap_zc(PacketType::RpcReq, b"rpc");
    relay_in.fill_peer_manager_hdr(10, 99, PacketType::RpcReq as u8);
    assert_eq!(
        g_b.check_ingress(id_a, &relay_in),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );
    assert_eq!(
        g_b.check_egress(id_a, &relay_in),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

    // Direct RpcReq addressed to local peer 42 passes.
    let mut direct_in = wrap_zc(PacketType::RpcReq, b"rpc");
    direct_in.fill_peer_manager_hdr(10, 42, PacketType::RpcReq as u8);
    assert_eq!(g_b.check_ingress(id_a, &direct_in), GuardDecision::Allow);

    // Local multicast/broadcast egress is classified separately from address_spoof.
    let mcast = wrap_zc(
        PacketType::Data,
        &build_ipv4_udp(ip_a, "224.0.0.251".parse().unwrap(), 5353, 5353),
    );
    assert_eq!(
        g_a.check_egress(id_b, &mcast),
        GuardDecision::Deny(GuardDropReason::LocalMulticastEgress)
    );
    assert_eq!(g_a.stats().address_spoof.load(Ordering::Relaxed), 0);
    assert_eq!(
        g_a.stats().local_multicast_egress.load(Ordering::Relaxed),
        1
    );

    // Exit-node SSRF to RFC 1918, CGNAT (Tailscale 100.64/10), and 0.0.0.1 must fail closed.
    let id_client = SecretKey::generate().public();
    let id_router = SecretKey::generate().public();
    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "client".to_owned(),
                endpoint_id: id_client,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["clients".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "exit".to_owned(),
                endpoint_id: id_router,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: vec!["routers".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: true,
            },
        ],
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["tag:clients".to_owned()],
                dst: vec!["exit".to_owned()],
                proto: PolicyProto::Tcp,
                ports: vec![PortRange::Any],
            }],
        },
    };
    let compiled = Arc::new(CompiledPolicy::compile(&payload).unwrap());
    let g_exit = MeshGuard::new(id_router, compiled);
    for blocked in [
        "0.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.100",
    ] {
        let mut pkt = wrap_zc(
            PacketType::Data,
            &build_ipv4_tcp(ip_a, blocked.parse().unwrap(), 50000, 443, TCP_FLAG_SYN, 0),
        );
        pkt.mut_peer_manager_header().unwrap().set_exit_node(true);
        assert_eq!(
            g_exit.check_ingress(id_client, &pkt),
            GuardDecision::Deny(GuardDropReason::AddressSpoof),
            "expected exit SSRF to {blocked} to be blocked"
        );
    }
}

#[test]
fn admits_stateful_icmp_frag_needed_for_live_flow_and_blocks_unmatched() {
    let (_id_a, id_b, g_a, _g_b) = make_pair_guards();
    let ip_a: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_b: Ipv4Addr = "10.77.0.2".parse().unwrap();

    // Build an ICMP Type 3 Code 4 (Fragmentation Needed) from B -> A referencing
    // an original TCP packet A:51000 -> B:22.
    let inner_tcp = build_ipv4_tcp(ip_a, ip_b, 51000, 22, TCP_FLAG_SYN, 0);
    let total = 20 + 8 + 28;
    let mut frag_needed = vec![0u8; total];
    frag_needed[0] = 0x45;
    frag_needed[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    frag_needed[8] = 64;
    frag_needed[9] = IP_PROTO_ICMP;
    frag_needed[12..16].copy_from_slice(&ip_b.octets());
    frag_needed[16..20].copy_from_slice(&ip_a.octets());
    frag_needed[20] = 3; // Destination Unreachable
    frag_needed[21] = 4; // Fragmentation Needed
    frag_needed[26..28].copy_from_slice(&1120u16.to_be_bytes()); // Next-Hop MTU
    frag_needed[28..56].copy_from_slice(&inner_tcp[..28]);
    let pmtud_pkt = wrap_zc(PacketType::Data, &frag_needed);

    // Before flow exists, PMTUD error must fail closed.
    assert_eq!(
        g_a.check_ingress(id_b, &pmtud_pkt),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Once A initiates TCP A:51000 -> B:22, PMTUD error for that live flow is admitted.
    let syn = wrap_zc(PacketType::Data, &inner_tcp);
    assert_eq!(g_a.check_egress(id_b, &syn), GuardDecision::Allow);
    assert_eq!(g_a.check_ingress(id_b, &pmtud_pkt), GuardDecision::Allow);
}
