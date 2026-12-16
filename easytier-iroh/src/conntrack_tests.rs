use std::time::Duration;

use iroh::SecretKey;

use super::*;

fn sample_key(peer: EndpointId, local_port: u16, proto: IpProto) -> FlowKey {
    FlowKey {
        peer,
        proto,
        local_ip: "10.77.0.1".parse().unwrap(),
        remote_ip: "10.77.0.2".parse().unwrap(),
        local_port,
        remote_port: 22,
        direction: FlowDirection::Outbound,
    }
}

#[test]
fn tracks_refreshes_and_expires_flows() {
    let peer = SecretKey::generate().public();
    let mut ct = Conntrack::with_capacity(8);
    let t0 = Instant::now();
    let key = sample_key(peer, 50000, IpProto::Udp);

    assert!(!ct.check_and_refresh(&key, t0));
    ct.record(key, t0);
    assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(30)));
    // Initiator refreshes at t0+35, extending cap to t0+95.
    assert!(ct.refresh_existing_initiator(0, &key, t0 + Duration::from_secs(35), false));
    assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(80)));
    // Expired after cap (t0+95).
    assert!(!ct.check_and_refresh(&key, t0 + Duration::from_secs(96)));
    assert!(ct.is_empty());
}

#[test]
fn enforces_strict_capacity_bound_and_peer_removal() {
    let peer_a = SecretKey::generate().public();
    let peer_b = SecretKey::generate().public();
    let mut ct = Conntrack::with_capacity(2);
    let t0 = Instant::now();

    let k1 = sample_key(peer_a, 1001, IpProto::Tcp);
    let k2 = sample_key(peer_b, 1002, IpProto::Tcp);
    let k3 = sample_key(peer_b, 1003, IpProto::Tcp);

    ct.record(k1, t0);
    ct.record(k2, t0 + Duration::from_secs(1));
    assert_eq!(ct.len(), 2);

    // Inserting k3 must evict k1 (earliest expiry) and stay at capacity 2.
    ct.record(k3, t0 + Duration::from_secs(2));
    assert_eq!(ct.len(), 2);
    assert!(!ct.check_and_refresh(&k1, t0 + Duration::from_secs(3)));
    assert!(ct.check_and_refresh(&k2, t0 + Duration::from_secs(3)));
    assert!(ct.check_and_refresh(&k3, t0 + Duration::from_secs(3)));

    ct.remove_peer(&peer_b);
    assert!(ct.is_empty());
}

#[test]
fn per_peer_quota_prevents_one_peer_from_evicting_another_and_fences_serial() {
    let peer_a = SecretKey::generate().public();
    let peer_b = SecretKey::generate().public();
    let mut ct = Conntrack::with_limits(8, 2);
    let t0 = Instant::now();

    let ka = sample_key(peer_a, 1001, IpProto::Udp);
    assert!(ct.record_for_serial(1, ka, t0, false));

    // Peer B floods 5 flows; its quota (2) evicts only Peer B's own oldest flows.
    for port in 2000..2005 {
        assert!(ct.record_for_serial(
            1,
            sample_key(peer_b, port, IpProto::Tcp),
            t0 + Duration::from_secs(u64::from(port - 1999)),
            false,
        ));
    }
    assert_eq!(ct.peer_len(&peer_b), 2);
    assert_eq!(ct.peer_len(&peer_a), 1);
    assert!(ct.check_and_refresh_for_serial(1, &ka, t0 + Duration::from_secs(10), false));

    // Advancing policy serial clears flows and rejects stale-serial insertions.
    ct.clear_for_serial(2);
    assert!(ct.is_empty());
    assert!(!ct.record_for_serial(1, ka, t0 + Duration::from_secs(11), false));
    assert!(ct.is_empty());
    assert!(ct.record_for_serial(2, ka, t0 + Duration::from_secs(11), false));
    assert_eq!(ct.len(), 1);
}

#[test]
fn closing_tcp_flag_distinguishes_rst_from_fin_half_close_and_allows_syn_reuse() {
    let peer = SecretKey::generate().public();
    let mut ct = Conntrack::with_capacity(8);
    let t0 = Instant::now();
    let key = sample_key(peer, 50000, IpProto::Tcp);

    // RST closes in 5s.
    assert!(ct.record_for_serial_detailed(1, key, t0, true, TcpCloseState::Open));
    assert!(ct.check_and_refresh_for_serial_detailed(
        1,
        &key,
        t0 + Duration::from_secs(10),
        TcpCloseState::Rst,
    ));
    assert!(ct.check_and_refresh_for_serial_detailed(
        1,
        &key,
        t0 + Duration::from_secs(14),
        TcpCloseState::Open,
    ));

    // Fresh SYN reusing the same 5-tuple after expiry resets stale closing slot!
    let t_reuse = t0 + Duration::from_secs(20);
    assert!(ct.record_for_serial_detailed(1, key, t_reuse, true, TcpCloseState::Open));
    assert!(ct.check_and_refresh_for_serial_detailed(
        1,
        &key,
        t_reuse + Duration::from_secs(1),
        TcpCloseState::Open,
    ));

    // Single FIN keeps half-closed stream alive for TCP_FIN_TIMEOUT (60s), not 5s.
    let t_fin = t_reuse + Duration::from_secs(5);
    assert!(ct.refresh_existing_initiator_detailed(1, &key, t_fin, TcpCloseState::Fin));
    assert!(ct.check_and_refresh_for_serial_detailed(
        1,
        &key,
        t_fin + Duration::from_secs(30),
        TcpCloseState::Open,
    ));
    assert!(!ct.check_and_refresh_for_serial_detailed(
        1,
        &key,
        t_fin + Duration::from_secs(61),
        TcpCloseState::Open,
    ));
}

#[test]
fn icmp_reply_does_not_double_icmp_timeout() {
    let peer = SecretKey::generate().public();
    let mut ct = Conntrack::with_capacity(8);
    let t0 = Instant::now();
    let key = sample_key(peer, 1234, IpProto::Icmp);

    ct.record(key, t0);
    assert!(ct.check_and_refresh(&key, t0 + Duration::from_secs(20)));
    // Must expire after ICMP_TIMEOUT (30s) without another initiator packet.
    assert!(!ct.check_and_refresh(&key, t0 + Duration::from_secs(31)));
}
