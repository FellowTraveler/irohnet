//! End-to-end integration tests wiring `easytier-iroh` into native EasyTier
//! instances via M1's `NativeExternalTransport` seam.

use std::time::Duration;

use easytier::instance::factory::NativeInstanceFactory;
use easytier_core::{
    connectivity::manual::ManualConnectorStatus, instance::manager::InstanceFactory as _,
    process_runtime::CoreProcessRuntime,
};
use easytier_iroh::{
    PEER_ALPN,
    admission::CODE_PEER_NOT_ALLOWED,
    build_external_transport,
    config::{DEFAULT_MESH_MTU, DEFAULT_NETWORK_NAME, NodeConfig, NodePeerConfig},
    endpoint::{IrohEndpoint, IrohEndpointConfig},
    endpoint_url,
    key_store::load_or_create_and_lock,
};
use iroh::{Endpoint, RelayMode, SecretKey, endpoint::presets};

#[tokio::test(flavor = "multi_thread")]
async fn instances_peer_over_iroh_with_iroh_only_admission() {
    let dir = tempfile::tempdir().unwrap();
    let key_a = load_or_create_and_lock(&dir.path().join("node-a.key")).unwrap();
    let key_b = load_or_create_and_lock(&dir.path().join("node-b.key")).unwrap();
    let id_a = key_a.endpoint_id();
    let id_b = key_b.endpoint_id();

    let cfg_a = NodeConfig {
        hostname: "node-a".to_owned(),
        virtual_ipv4: "10.77.0.1/16".parse().unwrap(),
        key_path: dir.path().join("node-a.key"),
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        exclude_cidrs: Vec::new(),
        peers: vec![NodePeerConfig {
            name: "node-b".to_owned(),
            endpoint_id: id_b,
            direct_addrs: Vec::new(),
        }],
    };
    let iroh_a = IrohEndpoint::bind(cfg_a.to_endpoint_config(key_a.secret_key().clone()))
        .await
        .unwrap();
    let addr_a = iroh_a.endpoint().addr().ip_addrs().next().copied().unwrap();

    let cfg_b = NodeConfig {
        hostname: "node-b".to_owned(),
        virtual_ipv4: "10.77.0.2/16".parse().unwrap(),
        key_path: dir.path().join("node-b.key"),
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        exclude_cidrs: Vec::new(),
        peers: vec![NodePeerConfig {
            name: "node-a".to_owned(),
            endpoint_id: id_a,
            direct_addrs: vec![addr_a],
        }],
    };
    let iroh_b = IrohEndpoint::bind(cfg_b.to_endpoint_config(key_b.secret_key().clone()))
        .await
        .unwrap();

    // Wire both instances using the production mesh-mode config (with
    // AllowedTunnelTypes::new(["iroh"]) installed by build_external_transport).
    // Startup succeeds cleanly without any internal ring tunnels.
    let node_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_a))
        .create(cfg_a.to_easytier_config(id_a), ())
        .unwrap();
    let node_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_b))
        .create(cfg_b.to_easytier_config(id_b), ())
        .unwrap();

    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    let url_a = endpoint_url(id_a);
    assert!(node_a.running_listeners().contains(&url_a));

    // Wait for node-b's configured iroh://<id_a> connector to connect and for
    // both sides to exchange peer handshakes.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let b_connected = node_b.list_connectors().iter().any(|connector| {
                connector.url == url_a && connector.status == ManualConnectorStatus::Connected
            });
            let a_sees_b = node_a
                .peer_manager()
                .get_peer_map()
                .list_peers()
                .contains(&node_b.peer_manager().my_peer_id());
            let b_sees_a = node_b
                .peer_manager()
                .get_peer_map()
                .list_peers()
                .contains(&node_a.peer_manager().my_peer_id());
            if b_connected && a_sees_b && b_sees_a {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node-a and node-b did not peer over iroh in time");

    // Verify connector remains Connected across reconnect ticks (1 s interval).
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        node_b.list_connectors().iter().any(|connector| {
            connector.url == url_a && connector.status == ManualConnectorStatus::Connected
        }),
        "connector did not stay Connected"
    );
    assert_eq!(node_a.peer_manager().get_peer_map().list_peers().len(), 1);
    assert_eq!(node_b.peer_manager().get_peer_map().list_peers().len(), 1);

    // An unauthorized 3rd endpoint must be rejected by after_handshake and
    // must never reach EasyTier.
    let intruder = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();
    let intruder_target = iroh::EndpointAddr::new(id_a).with_ip_addr(addr_a);
    if let Ok(conn) = tokio::time::timeout(
        Duration::from_secs(5),
        intruder.connect(intruder_target, PEER_ALPN),
    )
    .await
    .expect("intruder connect timed out")
    {
        let close_err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("intruder connection never closed");
        assert!(
            matches!(
                close_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
                    if frame.error_code == CODE_PEER_NOT_ALLOWED
            ),
            "unexpected close error for intruder: {close_err:?}"
        );
    }
    assert_eq!(
        node_a.peer_manager().get_peer_map().list_peers().len(),
        1,
        "intruder must not become an EasyTier peer"
    );

    intruder.close().await;
    node_b.stop().await;
    node_a.stop().await;
    iroh_b.close().await;
    iroh_a.close().await;
}

/// Optional relayed integration test when `IROH_TEST_RELAY_URL` is provided
/// (for example a local `iroh-relay --dev` in CI or the `irohgate` VM).
#[tokio::test(flavor = "multi_thread")]
async fn instances_peer_over_relayed_iroh_when_ip_transports_disabled() {
    let Ok(raw_relay) = std::env::var("IROH_TEST_RELAY_URL") else {
        return;
    };
    let relay_url: iroh::RelayUrl = raw_relay.parse().expect("valid IROH_TEST_RELAY_URL");

    let dir = tempfile::tempdir().unwrap();
    let key_a = load_or_create_and_lock(&dir.path().join("relay-a.key")).unwrap();
    let key_b = load_or_create_and_lock(&dir.path().join("relay-b.key")).unwrap();
    let id_a = key_a.endpoint_id();
    let id_b = key_b.endpoint_id();

    let cfg_a = NodeConfig {
        hostname: "relay-a".to_owned(),
        virtual_ipv4: "10.77.1.1/16".parse().unwrap(),
        key_path: dir.path().join("relay-a.key"),
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: None,
        relay_urls: vec![relay_url.clone()],
        relay_only: true,
        require_relay_v3: false,
        exclude_cidrs: Vec::new(),
        peers: vec![NodePeerConfig {
            name: "relay-b".to_owned(),
            endpoint_id: id_b,
            direct_addrs: Vec::new(),
        }],
    };
    let ep_cfg_a: IrohEndpointConfig = cfg_a.to_endpoint_config(key_a.secret_key().clone());
    let iroh_a = IrohEndpoint::bind(ep_cfg_a).await.unwrap();

    let cfg_b = NodeConfig {
        hostname: "relay-b".to_owned(),
        virtual_ipv4: "10.77.1.2/16".parse().unwrap(),
        key_path: dir.path().join("relay-b.key"),
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: None,
        relay_urls: vec![relay_url],
        relay_only: true,
        require_relay_v3: false,
        exclude_cidrs: Vec::new(),
        peers: vec![NodePeerConfig {
            name: "relay-a".to_owned(),
            endpoint_id: id_a,
            direct_addrs: Vec::new(),
        }],
    };
    let ep_cfg_b: IrohEndpointConfig = cfg_b.to_endpoint_config(key_b.secret_key().clone());
    let iroh_b = IrohEndpoint::bind(ep_cfg_b).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), iroh_a.endpoint().online())
        .await
        .expect("relay-a never came online on test relay");
    tokio::time::timeout(Duration::from_secs(10), iroh_b.endpoint().online())
        .await
        .expect("relay-b never came online on test relay");

    let node_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_a))
        .create(cfg_a.to_easytier_config(id_a), ())
        .unwrap();
    let node_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_b))
        .create(cfg_b.to_easytier_config(id_b), ())
        .unwrap();

    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let a_sees_b = node_a
                .peer_manager()
                .get_peer_map()
                .list_peers()
                .contains(&node_b.peer_manager().my_peer_id());
            let b_sees_a = node_b
                .peer_manager()
                .get_peer_map()
                .list_peers()
                .contains(&node_a.peer_manager().my_peer_id());
            if a_sees_b && b_sees_a {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("relay-a and relay-b did not peer over relay in time");

    node_b.stop().await;
    node_a.stop().await;
    iroh_b.close().await;
    iroh_a.close().await;
}
