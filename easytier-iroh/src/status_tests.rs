use super::*;

#[tokio::test]
async fn status_server_round_trips_snapshot_and_cleans_up_socket() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("irohnet.sock");
    let expected = StatusSnapshot {
        version: "0.1.0".to_owned(),
        mode: "signed-bundle".to_owned(),
        hostname: "mac-arm".to_owned(),
        endpoint_id: "abcd".to_owned(),
        virtual_ipv4: "10.77.0.1/16".to_owned(),
        uptime_secs: 42,
        bundle_serial: Some(7),
        policy_rules: 3,
        dns_listen: Some("127.0.0.1:10053".to_owned()),
        dns_tld: "mesh".to_owned(),
        advertise_routes: vec!["198.51.100.0/24".to_owned()],
        peer_routes: Vec::new(),
        exit_node: true,
        using_exit_node: None,
        guard: Some(GuardStatsSnapshot {
            allowed_control: 10,
            allowed_data: 50,
            total_dropped: 2,
            policy_denied: 1,
            address_spoof: 1,
            local_multicast_egress: 0,
            dropped_ingress: 2,
            dropped_egress: 0,
            forbidden_flags: 0,
            fragmented_ip: 0,
            disallowed_packet_type: 0,
        }),
        peers: vec![PeerStatusEntry {
            name: Some("mac-intel".to_owned()),
            endpoint_id: "ef01".to_owned(),
            ipv4: Some("10.77.0.2".to_owned()),
            connected: true,
            path: "direct".to_owned(),
            remote_addr: Some("ip:192.168.1.5:41641".to_owned()),
            max_datagram: Some(1288),
        }],
    };

    let snap_clone = expected.clone();
    let server = StatusServer::bind(sock.clone(), Arc::new(move || snap_clone.clone())).unwrap();
    let cancel = CancellationToken::new();
    server.spawn(cancel.clone());

    let got = query_status(&sock).await.unwrap();
    assert_eq!(got, expected);

    // Second bind on an active socket must fail instead of stealing it.
    let snap_clone2 = expected.clone();
    assert!(StatusServer::bind(sock.clone(), Arc::new(move || snap_clone2.clone())).is_err());

    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !sock.exists(),
        "status socket should be unlinked on shutdown"
    );
}
