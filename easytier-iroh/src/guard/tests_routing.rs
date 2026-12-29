use std::net::Ipv4Addr;

use iroh::SecretKey;

use super::{
    tests_core::{build_ipv4_tcp, build_ipv4_udp, make_pair_guards, wrap_zc},
    *,
};
use crate::{
    bundle::{
        BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, PolicyProto, PolicyRuleSpec,
        PolicySpec, PortRange,
    },
    packet_parse::{
        IP_PROTO_ICMP, IP_PROTO_TCP, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
    },
};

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
                    proto: PolicyProto::Tcp.into(),
                    ports: vec![PortRange::Range { start: 80, end: 80 }],
                },
                PolicyRuleSpec {
                    src: vec!["device:client".to_owned()],
                    dst: vec!["exit".to_owned()],
                    proto: PolicyProto::Tcp.into(),
                    ports: vec![PortRange::Range {
                        start: 443,
                        end: 443,
                    }],
                },
            ],
        },
        dns: Default::default(),
        expires_at: None,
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

    // Router trying to send EXIT_NODE traffic to non-exit client must be rejected.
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

    // Exit-node SSRF to loopback / cloud metadata / multicast / broadcast must fail closed.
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

    // Setting EXIT_NODE flag toward an advertised subnet IP must NOT bypass `cidr:` rules.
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

    // NO_PROXY flag on Data packets must fail closed.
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
    let (id_a, _id_b, _g_a, g_b) = make_pair_guards();
    let ip_a: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_b: Ipv4Addr = "10.77.0.2".parse().unwrap();

    let mut fwd_rpc = wrap_zc(PacketType::RpcReq, b"rpc-payload");
    fwd_rpc.mut_peer_manager_header().unwrap().forward_counter = 3;
    assert_eq!(
        g_b.check_ingress(id_a, &fwd_rpc),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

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

    let mut with_opts = vec![0u8; 44];
    with_opts[0] = 0x46;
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

    let now = std::time::Instant::now();
    let ping_ctrl = wrap_zc(PacketType::Ping, b"ping");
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

    let mut zero_fc = wrap_zc(PacketType::RpcReq, b"rpc");
    zero_fc.mut_peer_manager_header().unwrap().forward_counter = 0;
    assert_eq!(
        g_b.check_ingress(id_a, &zero_fc),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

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

    let mut direct_in = wrap_zc(PacketType::RpcReq, b"rpc");
    direct_in.fill_peer_manager_hdr(10, 42, PacketType::RpcReq as u8);
    assert_eq!(g_b.check_ingress(id_a, &direct_in), GuardDecision::Allow);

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
                proto: PolicyProto::Tcp.into(),
                ports: vec![PortRange::Any],
            }],
        },
        dns: Default::default(),
        expires_at: None,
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

    let inner_tcp = build_ipv4_tcp(ip_a, ip_b, 51000, 22, TCP_FLAG_SYN, 0);
    let total = 20 + 8 + 28;
    let mut frag_needed = vec![0u8; total];
    frag_needed[0] = 0x45;
    frag_needed[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    frag_needed[8] = 64;
    frag_needed[9] = IP_PROTO_ICMP;
    frag_needed[12..16].copy_from_slice(&ip_b.octets());
    frag_needed[16..20].copy_from_slice(&ip_a.octets());
    frag_needed[20] = 3;
    frag_needed[21] = 4;
    frag_needed[26..28].copy_from_slice(&1120u16.to_be_bytes());
    frag_needed[28..56].copy_from_slice(&inner_tcp[..28]);
    let pmtud_pkt = wrap_zc(PacketType::Data, &frag_needed);

    assert_eq!(
        g_a.check_ingress(id_b, &pmtud_pkt),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    let syn = wrap_zc(PacketType::Data, &inner_tcp);
    assert_eq!(g_a.check_egress(id_b, &syn), GuardDecision::Allow);
    assert_eq!(g_a.check_ingress(id_b, &pmtud_pkt), GuardDecision::Allow);
}

#[test]
fn enforces_policy_peer_control_gate_short_ping_expiry_exit_pinning_and_peer_id_binding() {
    let id_client = SecretKey::generate().public();
    let id_exit_a = SecretKey::generate().public();
    let id_exit_b = SecretKey::generate().public();
    let id_isolated = SecretKey::generate().public();
    let ip_client: Ipv4Addr = "10.77.0.1".parse().unwrap();
    let ip_wan: Ipv4Addr = "203.0.113.20".parse().unwrap();

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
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
                name: "exit-a".to_owned(),
                endpoint_id: id_exit_a,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: true,
            },
            BundleDevice {
                name: "exit-b".to_owned(),
                endpoint_id: id_exit_b,
                ipv4: "10.77.0.3".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: true,
            },
            BundleDevice {
                name: "isolated".to_owned(),
                endpoint_id: id_isolated,
                ipv4: "10.77.0.4".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["device:client".to_owned()],
                dst: vec!["exit".to_owned()],
                proto: PolicyProto::Tcp.into(),
                ports: vec![PortRange::Range {
                    start: 443,
                    end: 443,
                }],
            }],
        },
        dns: Default::default(),
        expires_at: None,
    };
    let compiled = Arc::new(CompiledPolicy::compile(&payload).unwrap());
    let guard = MeshGuard::new(id_client, compiled);
    guard.set_local_easytier_peer_id(100);

    // Policy-isolated member cannot send control packets.
    let mut ctrl = wrap_zc(PacketType::RpcReq, b"rpc");
    ctrl.fill_peer_manager_hdr(300, 100, PacketType::RpcReq as u8);
    assert_eq!(
        guard.check_ingress(id_isolated, &ctrl),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Short (<4B) Ping/Pong payloads must fail closed before reaching EasyTier.
    for short_type in [PacketType::Ping, PacketType::Pong] {
        let short = wrap_zc(short_type, b"123");
        assert_eq!(
            guard.check_ingress(id_exit_a, &short),
            GuardDecision::Deny(GuardDropReason::MalformedHeader)
        );
    }

    // Exit-node pinning blocks hijacking egress exit traffic to another exit_node = true peer.
    let mut exit_syn = wrap_zc(
        PacketType::Data,
        &build_ipv4_tcp(ip_client, ip_wan, 51000, 443, TCP_FLAG_SYN, 0),
    );
    exit_syn.fill_peer_manager_hdr(100, 200, PacketType::Data as u8);
    exit_syn
        .mut_peer_manager_header()
        .unwrap()
        .set_exit_node(true);
    guard.set_pinned_exit_node(Some(id_exit_a));
    assert_eq!(
        guard.check_egress(id_exit_a, &exit_syn),
        GuardDecision::Allow
    );
    assert_eq!(
        guard.check_egress(id_exit_b, &exit_syn),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );
    guard.set_pinned_exit_node(None);
    assert_eq!(
        guard.check_egress(id_exit_a, &exit_syn),
        GuardDecision::Deny(GuardDropReason::PolicyDenied)
    );

    // Inbound HandShake binds remote EasyTier peer_id and blocks spoofed from_peer_id or wrong to_peer_id.
    let mut bad_hs = wrap_zc(PacketType::HandShake, b"hs");
    bad_hs.fill_peer_manager_hdr(200, 999, PacketType::HandShake as u8);
    assert_eq!(
        guard.check_ingress(id_exit_a, &bad_hs),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );
    let mut ok_hs = wrap_zc(PacketType::HandShake, b"hs");
    ok_hs.fill_peer_manager_hdr(200, 0, PacketType::HandShake as u8);
    assert_eq!(guard.check_ingress(id_exit_a, &ok_hs), GuardDecision::Allow);
    let mut spoof_rpc = wrap_zc(PacketType::RpcReq, b"rpc");
    spoof_rpc.fill_peer_manager_hdr(201, 100, PacketType::RpcReq as u8);
    assert_eq!(
        guard.check_ingress(id_exit_a, &spoof_rpc),
        GuardDecision::Deny(GuardDropReason::ForwardedData)
    );

    // Expired bundle drops data-plane traffic fail-closed.
    let mut expired_payload = payload;
    expired_payload.serial = 2;
    expired_payload.expires_at = Some(1);
    guard.update_policy(Arc::new(CompiledPolicy::compile(&expired_payload).unwrap()));
    guard.set_pinned_exit_node(Some(id_exit_a));
    assert_eq!(
        guard.check_egress(id_exit_a, &exit_syn),
        GuardDecision::Deny(GuardDropReason::BundleExpired)
    );
}
