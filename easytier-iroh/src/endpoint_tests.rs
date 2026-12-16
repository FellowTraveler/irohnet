use std::time::Duration;

use super::*;

fn loopback_config(secret_key: SecretKey, peers: Vec<PeerHint>) -> IrohEndpointConfig {
    IrohEndpointConfig {
        secret_key,
        relay_urls: Vec::new(),
        peers,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        disable_ip_transports: false,
        require_relay_v3: false,
        excluded_cidrs: Vec::new(),
        mdns: MdnsMode::Off,
        extra_alpns: Vec::new(),
    }
}

#[tokio::test]
async fn memory_lookup_connects_two_minimal_endpoints_by_id_only() {
    let server_key = SecretKey::generate();
    let client_key = SecretKey::generate();

    let server = IrohEndpoint::bind(loopback_config(
        server_key,
        vec![PeerHint {
            id: client_key.public(),
            direct_addrs: Vec::new(),
        }],
    ))
    .await
    .unwrap();
    let server_sock = server.endpoint().addr().ip_addrs().next().copied().unwrap();

    let client = IrohEndpoint::bind(loopback_config(
        client_key,
        vec![PeerHint {
            id: server.id(),
            direct_addrs: vec![server_sock],
        }],
    ))
    .await
    .unwrap();

    let accept = tokio::spawn({
        let ep = server.endpoint().clone();
        async move { ep.accept().await.unwrap().await.unwrap() }
    });

    // Dial by EndpointId alone: MemoryLookup provides the loopback SocketAddr.
    let client_conn = tokio::time::timeout(
        Duration::from_secs(5),
        client.endpoint().connect(server.id(), PEER_ALPN),
    )
    .await
    .expect("connect timed out")
    .expect("connect by ID should succeed via MemoryLookup");

    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept timed out")
        .unwrap();
    assert_eq!(server_conn.remote_id(), client.id());
    assert_eq!(client_conn.remote_id(), server.id());

    // Bidi streams are capped at 0, so opening one must not succeed immediately.
    let bidi_result = tokio::time::timeout(Duration::from_millis(150), client_conn.open_bi()).await;
    assert!(
        bidi_result.is_err(),
        "bidi streams should be blocked when max_concurrent_bidi_streams = 0"
    );

    server.close().await;
    client.close().await;
}

#[tokio::test]
async fn fixed_bind_port_fails_when_already_bound() {
    let first = IrohEndpoint::bind(loopback_config(SecretKey::generate(), Vec::new()))
        .await
        .unwrap();
    let occupied = first.endpoint().addr().ip_addrs().next().copied().unwrap();

    let mut second_cfg = loopback_config(SecretKey::generate(), Vec::new());
    second_cfg.bind_addr = Some(occupied);
    let err = IrohEndpoint::bind(second_cfg).await.unwrap_err();
    assert!(
        err.to_string().contains("failed to bind iroh endpoint"),
        "{err:#}"
    );

    first.close().await;
}
