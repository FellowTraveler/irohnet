//! End-to-end integration tests wiring `easytier-iroh` into native EasyTier
//! instances via M1's `NativeExternalTransport` seam.

use std::{sync::Arc, time::Duration};

use easytier::instance::factory::NativeInstanceFactory;
use easytier_core::{
    connectivity::manual::ManualConnectorStatus, instance::manager::InstanceFactory as _,
    process_runtime::CoreProcessRuntime,
};
use easytier_iroh::{
    BUNDLE_ALPN, PEER_ALPN,
    admission::CODE_PEER_NOT_ALLOWED,
    build_external_transport, build_guarded_external_transport,
    bundle::{
        ApplyOutcome, BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, BundleStore, PolicyProto,
        PolicyRuleSpec, PolicySpec, SignedBundle,
    },
    bundle_sync::BundleRuntime,
    config::{DEFAULT_MESH_MTU, DEFAULT_NETWORK_NAME, NodeConfig, NodePeerConfig},
    endpoint::{IrohEndpoint, IrohEndpointConfig},
    endpoint_url,
    guard::MeshGuard,
    key_store::load_or_create_and_lock,
    mdns::MdnsMode,
    policy::CompiledPolicy,
    registry::{CODE_PEER_REVOKED, ConnectionRegistry},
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
        virtual_ipv4: Some("10.77.0.1/16".parse().unwrap()),
        key_path: dir.path().join("node-a.key"),
        admin_pubkey: None,
        bundle_path: None,
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: Some(easytier_iroh::dns::DEFAULT_DNS_TLD.to_owned()),
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        peers: vec![NodePeerConfig {
            name: "node-b".to_owned(),
            endpoint_id: id_b,
            direct_addrs: Vec::new(),
        }],
    };
    let iroh_a = IrohEndpoint::bind(
        cfg_a
            .to_endpoint_config(key_a.secret_key().clone())
            .unwrap(),
    )
    .await
    .unwrap();
    let addr_a = iroh_a.endpoint().addr().ip_addrs().next().copied().unwrap();

    let cfg_b = NodeConfig {
        hostname: "node-b".to_owned(),
        virtual_ipv4: Some("10.77.0.2/16".parse().unwrap()),
        key_path: dir.path().join("node-b.key"),
        admin_pubkey: None,
        bundle_path: None,
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: Some(easytier_iroh::dns::DEFAULT_DNS_TLD.to_owned()),
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        peers: vec![NodePeerConfig {
            name: "node-a".to_owned(),
            endpoint_id: id_a,
            direct_addrs: vec![addr_a],
        }],
    };
    let iroh_b = IrohEndpoint::bind(
        cfg_b
            .to_endpoint_config(key_b.secret_key().clone())
            .unwrap(),
    )
    .await
    .unwrap();

    // Wire both instances using the production mesh-mode config (with
    // AllowedTunnelTypes::new(["iroh"]) installed by build_external_transport).
    // Startup succeeds cleanly without any internal ring tunnels.
    let node_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_a))
        .create(cfg_a.to_easytier_config(id_a).unwrap(), ())
        .unwrap();
    let node_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_b))
        .create(cfg_b.to_easytier_config(id_b).unwrap(), ())
        .unwrap();

    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    let url_a = endpoint_url(id_a).unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn bundle_sync_and_live_peer_revocation_over_iroh() {
    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
    let rogue_admin = SecretKey::generate();
    let key_a = load_or_create_and_lock(&dir.path().join("a.key")).unwrap();
    let key_b = load_or_create_and_lock(&dir.path().join("b.key")).unwrap();
    let key_c = load_or_create_and_lock(&dir.path().join("c.key")).unwrap();
    let (id_a, id_b, id_c) = (
        key_a.endpoint_id(),
        key_b.endpoint_id(),
        key_c.endpoint_id(),
    );

    let make_bundle = |serial: u64,
                       addr_a: Option<std::net::SocketAddr>,
                       addr_b: Option<std::net::SocketAddr>,
                       include_c: bool,
                       signer: &SecretKey| {
        let mut devices = vec![
            BundleDevice {
                name: "node-a".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.2.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: addr_a.into_iter().collect(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "node-b".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.2.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: addr_b.into_iter().collect(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ];
        if include_c {
            devices.push(BundleDevice {
                name: "node-c".to_owned(),
                endpoint_id: id_c,
                ipv4: "10.77.2.3".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            });
        }
        let payload = BundlePayload {
            version: BUNDLE_FORMAT_VERSION,
            serial,
            network_name: DEFAULT_NETWORK_NAME.to_owned(),
            subnet: "10.77.0.0/16".parse().unwrap(),
            relay_urls: Vec::new(),
            devices,
            policy: PolicySpec {
                rules: vec![PolicyRuleSpec {
                    src: vec!["*".to_owned()],
                    dst: vec!["*".to_owned()],
                    proto: PolicyProto::Icmp,
                    ports: Vec::new(),
                }],
            },
        };
        SignedBundle::sign(&payload, signer).unwrap()
    };

    let b1 = make_bundle(1, None, None, true, &admin);
    let path_a = dir.path().join("a.bundle");
    let path_b = dir.path().join("b.bundle");
    std::fs::write(&path_a, b1.raw_bytes()).unwrap();
    std::fs::write(&path_b, b1.raw_bytes()).unwrap();

    let store_a = Arc::new(BundleStore::load(admin.public(), path_a.clone(), None).unwrap());
    let store_b = Arc::new(BundleStore::load(admin.public(), path_b.clone(), None).unwrap());

    let cfg_a = NodeConfig {
        hostname: String::new(),
        virtual_ipv4: None,
        key_path: dir.path().join("a.key"),
        admin_pubkey: Some(admin.public()),
        bundle_path: Some(path_a),
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: Some(easytier_iroh::dns::DEFAULT_DNS_TLD.to_owned()),
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        peers: Vec::new(),
    };
    let cfg_b = NodeConfig {
        key_path: dir.path().join("b.key"),
        bundle_path: Some(path_b),
        ..cfg_a.clone()
    };

    let res_a = cfg_a.resolve_with_bundle(id_a, &store_a.current()).unwrap();
    let res_b = cfg_b.resolve_with_bundle(id_b, &store_b.current()).unwrap();

    let iroh_a =
        IrohEndpoint::bind(cfg_a.to_bundle_endpoint_config(key_a.secret_key().clone(), &res_a))
            .await
            .unwrap();
    let iroh_b =
        IrohEndpoint::bind(cfg_b.to_bundle_endpoint_config(key_b.secret_key().clone(), &res_b))
            .await
            .unwrap();
    let addr_a = iroh_a.endpoint().addr().ip_addrs().next().copied().unwrap();
    let addr_b = iroh_b.endpoint().addr().ip_addrs().next().copied().unwrap();
    iroh_a.set_peer_addrs(id_b, &[addr_b]);
    iroh_b.set_peer_addrs(id_a, &[addr_a]);

    let pol = Arc::new(CompiledPolicy::compile(b1.payload()).unwrap());
    let rt_a = BundleRuntime::new(
        id_a,
        iroh_a.clone(),
        store_a.clone(),
        Arc::new(MeshGuard::new(id_a, pol.clone())),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_a.allowlist().clone(),
        )),
    );
    let rt_b = BundleRuntime::new(
        id_b,
        iroh_b.clone(),
        store_b.clone(),
        Arc::new(MeshGuard::new(id_b, pol)),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_b.allowlist().clone(),
        )),
    );

    let node_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_a, rt_a.clone()))
        .create(cfg_a.to_bundle_easytier_config(id_a, &res_a).unwrap(), ())
        .unwrap();
    let node_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_b, rt_b.clone()))
        .create(cfg_b.to_bundle_easytier_config(id_b, &res_b).unwrap(), ())
        .unwrap();

    node_a.start().await.unwrap();
    node_b.start().await.unwrap();

    // Wait for guarded A and B to peer over iroh://.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let a_sees_b = node_a
                .peer_manager()
                .get_peer_map()
                .list_peers()
                .contains(&node_b.peer_manager().my_peer_id());
            if a_sees_b {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("guarded A and B did not peer");

    // Node C (currently enrolled in serial 1) opens a live connection to B.
    let ep_c = Endpoint::builder(presets::Minimal)
        .secret_key(key_c.secret_key().clone())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .alpns(vec![PEER_ALPN.to_vec(), BUNDLE_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let target_b = iroh::EndpointAddr::new(id_b).with_ip_addr(addr_b);
    let conn_c_to_b = tokio::time::timeout(
        Duration::from_secs(5),
        ep_c.connect(target_b.clone(), PEER_ALPN),
    )
    .await
    .unwrap()
    .expect("enrolled node C should connect to B under serial 1");

    // Admin signs serial 2 revoking C, applies on A, and syncs A -> B over BUNDLE_ALPN.
    let b2 = make_bundle(2, Some(addr_a), Some(addr_b), false, &admin);
    assert!(matches!(
        store_a.apply_network_bundle(b2.raw_bytes()).unwrap(),
        ApplyOutcome::Applied(_)
    ));
    rt_a.apply_verified_bundle(&b2).unwrap();
    rt_a.sync_with_peer(id_b).await.unwrap();

    // B must apply serial 2 and immediately close C's live connection with CODE_PEER_REVOKED.
    assert_eq!(store_b.current().serial(), 2);
    let close_err = tokio::time::timeout(Duration::from_secs(5), conn_c_to_b.closed())
        .await
        .expect("revoked node C connection did not close promptly");
    assert!(
        matches!(
            close_err,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == CODE_PEER_REVOKED
        ),
        "unexpected close error for revoked C: {close_err:?}"
    );

    // Reconnection attempt by revoked C must now fail admission.
    if let Ok(conn) =
        tokio::time::timeout(Duration::from_secs(5), ep_c.connect(target_b, PEER_ALPN))
            .await
            .unwrap()
    {
        let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .unwrap();
        assert!(matches!(
            err,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == CODE_PEER_NOT_ALLOWED
        ));
    }

    // Forged bundle (wrong admin key) and replayed serial 1 must be rejected by B.
    let forged = make_bundle(3, Some(addr_a), Some(addr_b), true, &rogue_admin);
    assert!(store_b.apply_network_bundle(forged.raw_bytes()).is_err());
    assert!(matches!(
        store_b.apply_network_bundle(b1.raw_bytes()).unwrap(),
        ApplyOutcome::RejectedRollback {
            current: 2,
            offered: 1
        }
    ));
    assert_eq!(store_b.current().serial(), 2);

    ep_c.close().await;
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
        virtual_ipv4: Some("10.77.1.1/16".parse().unwrap()),
        key_path: dir.path().join("relay-a.key"),
        admin_pubkey: None,
        bundle_path: None,
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: None,
        relay_urls: vec![relay_url.clone()],
        relay_only: true,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: Some(easytier_iroh::dns::DEFAULT_DNS_TLD.to_owned()),
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        peers: vec![NodePeerConfig {
            name: "relay-b".to_owned(),
            endpoint_id: id_b,
            direct_addrs: Vec::new(),
        }],
    };
    let ep_cfg_a: IrohEndpointConfig = cfg_a
        .to_endpoint_config(key_a.secret_key().clone())
        .unwrap();
    let iroh_a = IrohEndpoint::bind(ep_cfg_a).await.unwrap();

    let cfg_b = NodeConfig {
        hostname: "relay-b".to_owned(),
        virtual_ipv4: Some("10.77.1.2/16".parse().unwrap()),
        key_path: dir.path().join("relay-b.key"),
        admin_pubkey: None,
        bundle_path: None,
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: DEFAULT_MESH_MTU,
        no_tun: true,
        dev_name: None,
        bind_addr: None,
        relay_urls: vec![relay_url],
        relay_only: true,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: Some(easytier_iroh::dns::DEFAULT_DNS_TLD.to_owned()),
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        peers: vec![NodePeerConfig {
            name: "relay-a".to_owned(),
            endpoint_id: id_a,
            direct_addrs: Vec::new(),
        }],
    };
    let ep_cfg_b: IrohEndpointConfig = cfg_b
        .to_endpoint_config(key_b.secret_key().clone())
        .unwrap();
    let iroh_b = IrohEndpoint::bind(ep_cfg_b).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), iroh_a.endpoint().online())
        .await
        .expect("relay-a never came online on test relay");
    tokio::time::timeout(Duration::from_secs(10), iroh_b.endpoint().online())
        .await
        .expect("relay-b never came online on test relay");

    let node_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_a))
        .create(cfg_a.to_easytier_config(id_a).unwrap(), ())
        .unwrap();
    let node_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_external_transport(&iroh_b))
        .create(cfg_b.to_easytier_config(id_b).unwrap(), ())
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
