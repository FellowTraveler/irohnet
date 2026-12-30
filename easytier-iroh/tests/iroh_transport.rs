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
    mglru::{
        DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS, DEFAULT_MAX_INACTIVE_TUNNELS, MglruConfig, TunnelPoolMode,
    },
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
        extra_key_paths: Vec::new(),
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
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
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
        extra_key_paths: Vec::new(),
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
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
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
                    proto: PolicyProto::Icmp.into(),
                    ports: Vec::new(),
                }],
            },
            dns: Default::default(),
            expires_at: None,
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
        extra_key_paths: Vec::new(),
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
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
        peers: Vec::new(),
    };
    let cfg_b = NodeConfig {
        key_path: dir.path().join("b.key"),
        extra_key_paths: Vec::new(),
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
        extra_key_paths: Vec::new(),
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
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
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
        extra_key_paths: Vec::new(),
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
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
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

#[tokio::test(flavor = "multi_thread")]
async fn cohosted_multi_key_identities_share_factory_and_propagate_bundles() {
    use std::collections::HashSet;

    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
    let key_svc1 = load_or_create_and_lock(&dir.path().join("svc1.key")).unwrap();
    let key_svc2 = load_or_create_and_lock(&dir.path().join("svc2.key")).unwrap();
    let key_client = load_or_create_and_lock(&dir.path().join("client.key")).unwrap();
    let (id_1, id_2, id_client) = (
        key_svc1.endpoint_id(),
        key_svc2.endpoint_id(),
        key_client.endpoint_id(),
    );

    let make_bundle = |serial: u64,
                       addr_1: Option<std::net::SocketAddr>,
                       addr_2: Option<std::net::SocketAddr>,
                       addr_client: Option<std::net::SocketAddr>,
                       include_client: bool| {
        let mut devices = vec![
            BundleDevice {
                name: "files".to_owned(),
                endpoint_id: id_1,
                ipv4: "10.77.5.10".parse().unwrap(),
                tags: vec!["services".to_owned()],
                direct_addrs: addr_1.into_iter().collect(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "db".to_owned(),
                endpoint_id: id_2,
                ipv4: "10.77.5.11".parse().unwrap(),
                tags: vec!["services".to_owned()],
                direct_addrs: addr_2.into_iter().collect(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ];
        if include_client {
            devices.push(BundleDevice {
                name: "client".to_owned(),
                endpoint_id: id_client,
                ipv4: "10.77.5.1".parse().unwrap(),
                tags: vec!["workstations".to_owned()],
                direct_addrs: addr_client.into_iter().collect(),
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
                    proto: PolicyProto::Icmp.into(),
                    ports: Vec::new(),
                }],
            },
            dns: Default::default(),
            expires_at: None,
        };
        SignedBundle::sign(&payload, &admin).unwrap()
    };

    let b1 = make_bundle(1, None, None, None, true);
    let server_bundle_path = dir.path().join("server.signed");
    let client_bundle_path = dir.path().join("client.signed");
    std::fs::write(&server_bundle_path, b1.raw_bytes()).unwrap();
    std::fs::write(&client_bundle_path, b1.raw_bytes()).unwrap();

    let server_store =
        Arc::new(BundleStore::load(admin.public(), server_bundle_path.clone(), None).unwrap());
    let client_store =
        Arc::new(BundleStore::load(admin.public(), client_bundle_path.clone(), None).unwrap());

    let server_cfg = NodeConfig {
        hostname: String::new(),
        virtual_ipv4: None,
        key_path: dir.path().join("svc1.key"),
        extra_key_paths: vec![dir.path().join("svc2.key")],
        admin_pubkey: Some(admin.public()),
        bundle_path: Some(server_bundle_path),
        serial_state_path: None,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        mtu: 1120,
        no_tun: true,
        dev_name: None,
        bind_addr: None,
        relay_urls: Vec::new(),
        relay_only: false,
        require_relay_v3: false,
        relay_auth_token: None,
        mdns: MdnsMode::Off,
        exclude_cidrs: Vec::new(),
        dns_listen_addr: None,
        dns_tld: None,
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
        peers: Vec::new(),
    };
    let client_cfg = NodeConfig {
        key_path: dir.path().join("client.key"),
        extra_key_paths: Vec::new(),
        bundle_path: Some(client_bundle_path),
        ..server_cfg.clone()
    };

    let res_1 = server_cfg
        .resolve_with_bundle_excluding(id_1, &b1, &[id_2], false)
        .unwrap();
    let res_2 = server_cfg
        .resolve_with_bundle_excluding(id_2, &b1, &[id_1], false)
        .unwrap();
    let res_client = client_cfg.resolve_with_bundle(id_client, &b1).unwrap();
    assert_eq!(res_1.peers.len(), 1);
    assert_eq!(res_2.peers.len(), 1);
    assert_eq!(res_client.peers.len(), 2);

    let mut ep_cfg_1 = server_cfg.to_bundle_endpoint_config(key_svc1.secret_key().clone(), &res_1);
    ep_cfg_1.bind_addr = Some("127.0.0.1:0".parse().unwrap());
    let mut ep_cfg_2 = server_cfg.to_bundle_endpoint_config(key_svc2.secret_key().clone(), &res_2);
    ep_cfg_2.bind_addr = Some("127.0.0.1:0".parse().unwrap());
    let mut ep_cfg_client =
        client_cfg.to_bundle_endpoint_config(key_client.secret_key().clone(), &res_client);
    ep_cfg_client.bind_addr = Some("127.0.0.1:0".parse().unwrap());

    let iroh_1 = IrohEndpoint::bind(ep_cfg_1).await.unwrap();
    let iroh_2 = IrohEndpoint::bind(ep_cfg_2).await.unwrap();
    let iroh_client = IrohEndpoint::bind(ep_cfg_client).await.unwrap();

    let addr_1 = iroh_1.endpoint().addr().ip_addrs().next().copied().unwrap();
    let addr_2 = iroh_2.endpoint().addr().ip_addrs().next().copied().unwrap();
    let addr_client = iroh_client
        .endpoint()
        .addr()
        .ip_addrs()
        .next()
        .copied()
        .unwrap();

    let compiled = Arc::new(CompiledPolicy::compile(b1.payload()).unwrap());
    let rt_1 = BundleRuntime::with_siblings(
        id_1,
        iroh_1.clone(),
        server_store.clone(),
        Arc::new(MeshGuard::new(id_1, compiled.clone())),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_1.allowlist().clone(),
        )),
        None,
        HashSet::from([id_2]),
    );
    let rt_2 = BundleRuntime::with_siblings(
        id_2,
        iroh_2.clone(),
        server_store.clone(),
        Arc::new(MeshGuard::new(id_2, compiled.clone())),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_2.allowlist().clone(),
        )),
        None,
        HashSet::from([id_1]),
    );
    BundleRuntime::link_cohosted(&[rt_1.clone(), rt_2.clone()]);

    let rt_client = BundleRuntime::new(
        id_client,
        iroh_client.clone(),
        client_store.clone(),
        Arc::new(MeshGuard::new(id_client, compiled)),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_client.allowlist().clone(),
        )),
    );

    // Advance serial 1 -> 2 with loopback direct_addrs; applying on rt_1 must
    // also propagate automatically to co-hosted rt_2 via link_cohosted.
    let b2 = make_bundle(2, Some(addr_1), Some(addr_2), Some(addr_client), true);
    server_store.apply_network_bundle(b2.raw_bytes()).unwrap();
    client_store.apply_network_bundle(b2.raw_bytes()).unwrap();
    assert!(rt_1.apply_latest_from_store().unwrap());
    assert!(rt_client.apply_latest_from_store().unwrap());

    assert!(!iroh_1.allowlist().is_allowed(&id_2));
    assert!(!iroh_2.allowlist().is_allowed(&id_1));
    assert!(iroh_1.allowlist().is_allowed(&id_client));
    assert!(iroh_2.allowlist().is_allowed(&id_client));

    let server_factory =
        NativeInstanceFactory::new(CoreProcessRuntime::new()).with_shared_subnet_tun();
    let inst_1 = server_factory
        .create_with_external_transport(
            server_cfg.to_bundle_easytier_config(id_1, &res_1).unwrap(),
            build_guarded_external_transport(&iroh_1, rt_1.clone()),
        )
        .unwrap();
    let inst_2 = server_factory
        .create_with_external_transport(
            server_cfg.to_bundle_easytier_config(id_2, &res_2).unwrap(),
            build_guarded_external_transport(&iroh_2, rt_2.clone()),
        )
        .unwrap();
    let inst_client = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(
            &iroh_client,
            rt_client.clone(),
        ))
        .create(
            client_cfg
                .to_bundle_easytier_config(id_client, &res_client)
                .unwrap(),
            (),
        )
        .unwrap();

    inst_1.start().await.unwrap();
    inst_2.start().await.unwrap();
    inst_client.start().await.unwrap();

    // Remote client must peer with BOTH co-hosted identities simultaneously.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let live = rt_client.registry().live_connections();
            if live.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("client did not peer with both co-hosted identities in time");

    // Revoking the client in serial 3 applied on rt_1 must propagate to rt_2.
    let b3 = make_bundle(3, Some(addr_1), Some(addr_2), None, false);
    server_store.apply_network_bundle(b3.raw_bytes()).unwrap();
    rt_1.apply_latest_from_store().unwrap();
    assert!(!iroh_1.allowlist().is_allowed(&id_client));
    assert!(!iroh_2.allowlist().is_allowed(&id_client));

    inst_client.stop().await;
    inst_2.stop().await;
    inst_1.stop().await;
    iroh_client.close().await;
    iroh_2.close().await;
    iroh_1.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_scoped_peering_and_dynamic_bundle_reload() {
    use easytier_iroh::bundle_sync::attach_instance_dial_sync;

    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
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
                       addr_c: Option<std::net::SocketAddr>,
                       allow_c: bool| {
        let mut rules = vec![PolicyRuleSpec {
            src: vec!["device:node-a".to_owned()],
            dst: vec!["device:node-b".to_owned()],
            proto: PolicyProto::Icmp.into(),
            ports: Vec::new(),
        }];
        if allow_c {
            rules.push(PolicyRuleSpec {
                src: vec!["device:node-a".to_owned()],
                dst: vec!["device:node-c".to_owned()],
                proto: PolicyProto::Icmp.into(),
                ports: Vec::new(),
            });
        }
        let payload = BundlePayload {
            version: BUNDLE_FORMAT_VERSION,
            serial,
            network_name: DEFAULT_NETWORK_NAME.to_owned(),
            subnet: "10.77.0.0/16".parse().unwrap(),
            relay_urls: Vec::new(),
            devices: vec![
                BundleDevice {
                    name: "node-a".to_owned(),
                    endpoint_id: id_a,
                    ipv4: "10.77.9.1".parse().unwrap(),
                    tags: Vec::new(),
                    direct_addrs: addr_a.into_iter().collect(),
                    advertise_routes: Vec::new(),
                    exit_node: false,
                },
                BundleDevice {
                    name: "node-b".to_owned(),
                    endpoint_id: id_b,
                    ipv4: "10.77.9.2".parse().unwrap(),
                    tags: Vec::new(),
                    direct_addrs: addr_b.into_iter().collect(),
                    advertise_routes: Vec::new(),
                    exit_node: false,
                },
                BundleDevice {
                    name: "node-c".to_owned(),
                    endpoint_id: id_c,
                    ipv4: "10.77.9.3".parse().unwrap(),
                    tags: Vec::new(),
                    direct_addrs: addr_c.into_iter().collect(),
                    advertise_routes: Vec::new(),
                    exit_node: false,
                },
            ],
            policy: PolicySpec { rules },
            dns: Default::default(),
            expires_at: None,
        };
        SignedBundle::sign(&payload, &admin).unwrap()
    };

    let b1 = make_bundle(1, None, None, None, false);
    let path_a = dir.path().join("a.signed");
    let path_b = dir.path().join("b.signed");
    let path_c = dir.path().join("c.signed");
    std::fs::write(&path_a, b1.raw_bytes()).unwrap();
    std::fs::write(&path_b, b1.raw_bytes()).unwrap();
    std::fs::write(&path_c, b1.raw_bytes()).unwrap();

    let store_a = Arc::new(BundleStore::load(admin.public(), path_a.clone(), None).unwrap());
    let store_b = Arc::new(BundleStore::load(admin.public(), path_b.clone(), None).unwrap());
    let store_c = Arc::new(BundleStore::load(admin.public(), path_c.clone(), None).unwrap());

    let mk_cfg = |key_file: &str, bundle_path: std::path::PathBuf| NodeConfig {
        hostname: String::new(),
        virtual_ipv4: None,
        key_path: dir.path().join(key_file),
        extra_key_paths: Vec::new(),
        admin_pubkey: Some(admin.public()),
        bundle_path: Some(bundle_path),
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
        dns_tld: None,
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
        peers: Vec::new(),
    };
    let cfg_a = mk_cfg("a.key", path_a);
    let cfg_b = mk_cfg("b.key", path_b);
    let cfg_c = mk_cfg("c.key", path_c);

    let res_a = cfg_a.resolve_with_bundle(id_a, &b1).unwrap();
    let res_b = cfg_b.resolve_with_bundle(id_b, &b1).unwrap();
    let res_c = cfg_c.resolve_with_bundle(id_c, &b1).unwrap();
    assert_eq!(res_a.dial_peers.len(), 1);
    assert_eq!(res_b.dial_peers.len(), 1);
    assert!(res_c.dial_peers.is_empty());

    let iroh_a =
        IrohEndpoint::bind(cfg_a.to_bundle_endpoint_config(key_a.secret_key().clone(), &res_a))
            .await
            .unwrap();
    let iroh_b =
        IrohEndpoint::bind(cfg_b.to_bundle_endpoint_config(key_b.secret_key().clone(), &res_b))
            .await
            .unwrap();
    let iroh_c =
        IrohEndpoint::bind(cfg_c.to_bundle_endpoint_config(key_c.secret_key().clone(), &res_c))
            .await
            .unwrap();
    let addr_a = iroh_a.endpoint().addr().ip_addrs().next().copied().unwrap();
    let addr_b = iroh_b.endpoint().addr().ip_addrs().next().copied().unwrap();
    let addr_c = iroh_c.endpoint().addr().ip_addrs().next().copied().unwrap();
    iroh_a.set_peer_addrs(id_b, &[addr_b]);
    iroh_a.set_peer_addrs(id_c, &[addr_c]);
    iroh_b.set_peer_addrs(id_a, &[addr_a]);
    iroh_c.set_peer_addrs(id_a, &[addr_a]);

    let pol1 = Arc::new(CompiledPolicy::compile(b1.payload()).unwrap());
    let mk_rt = |id, iroh: &IrohEndpoint, store: &Arc<BundleStore>| {
        BundleRuntime::new(
            id,
            iroh.clone(),
            store.clone(),
            Arc::new(MeshGuard::new(id, pol1.clone())),
            Arc::new(ConnectionRegistry::with_allowlist(iroh.allowlist().clone())),
        )
    };
    let rt_a = mk_rt(id_a, &iroh_a, &store_a);
    let rt_b = mk_rt(id_b, &iroh_b, &store_b);
    let rt_c = mk_rt(id_c, &iroh_c, &store_c);

    let inst_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_a, rt_a.clone()))
        .create(cfg_a.to_bundle_easytier_config(id_a, &res_a).unwrap(), ())
        .unwrap();
    let inst_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_b, rt_b.clone()))
        .create(cfg_b.to_bundle_easytier_config(id_b, &res_b).unwrap(), ())
        .unwrap();
    let inst_c = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_c, rt_c.clone()))
        .create(cfg_c.to_bundle_easytier_config(id_c, &res_c).unwrap(), ())
        .unwrap();
    attach_instance_dial_sync(&rt_a, &inst_a);
    attach_instance_dial_sync(&rt_b, &inst_b);
    attach_instance_dial_sync(&rt_c, &inst_c);

    inst_a.start().await.unwrap();
    inst_b.start().await.unwrap();
    inst_c.start().await.unwrap();

    // Serial 1: A <-> B connects; policy-isolated C has zero EasyTier connectors and zero live tunnels.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if rt_a
                .registry()
                .live_connections()
                .iter()
                .any(|(p, _)| *p == id_b)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("A did not connect to permitted peer B");
    assert_eq!(inst_a.list_connectors().len(), 1);
    assert!(inst_c.list_connectors().is_empty());
    assert!(rt_c.registry().live_connections().is_empty());

    // Serial 2: add policy rule A -> C and gossip it from A to isolated C over irohnet/bundle/1.
    let b2 = make_bundle(2, Some(addr_a), Some(addr_b), Some(addr_c), true);
    store_a.apply_network_bundle(b2.raw_bytes()).unwrap();
    rt_a.apply_latest_from_store().unwrap();
    rt_a.sync_with_peer(id_c).await.unwrap();

    // Wait for C to ingest serial 2 and dynamically peer with A (zero restart!).
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let a_has_c = rt_a
                .registry()
                .live_connections()
                .iter()
                .any(|(p, _)| *p == id_c);
            let c_has_a = rt_c
                .registry()
                .live_connections()
                .iter()
                .any(|(p, _)| *p == id_a);
            if store_c.current().serial() == 2 && a_has_c && c_has_a {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("A and C did not dynamically peer after serial 2 policy addition");
    assert_eq!(inst_a.list_connectors().len(), 2);
    assert_eq!(inst_c.list_connectors().len(), 1);

    // Serial 3: remove A -> C rule while keeping C enrolled; data-plane tunnel tears down cleanly,
    // connectors are removed, A <-> B stays alive, and C stays in A's gossip allowlist.
    let b3 = make_bundle(3, Some(addr_a), Some(addr_b), Some(addr_c), false);
    store_a.apply_network_bundle(b3.raw_bytes()).unwrap();
    rt_a.apply_latest_from_store().unwrap();
    rt_a.sync_with_peer(id_c).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if store_c.current().serial() == 3
                && inst_a.list_connectors().len() == 1
                && inst_c.list_connectors().is_empty()
                && !rt_a
                    .registry()
                    .live_connections()
                    .iter()
                    .any(|(p, _)| *p == id_c)
                && rt_c.registry().live_connections().is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("A <-> C tunnel/connectors did not tear down cleanly after serial 3");
    assert!(iroh_a.allowlist().is_allowed(&id_c));
    assert!(
        rt_a.registry()
            .live_connections()
            .iter()
            .any(|(p, _)| *p == id_b)
    );

    inst_c.stop().await;
    inst_b.stop().await;
    inst_a.stop().await;
    iroh_c.close().await;
    iroh_b.close().await;
    iroh_a.close().await;
}

fn build_test_icmp_echo_v4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut pkt = vec![0u8; 28];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(28u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // IPv4 header checksum
    let mut sum: u32 = 0;
    for chunk in pkt[..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    // ICMP Echo Request (type=8, code=0, id=1, seq=1)
    pkt[20] = 8;
    pkt[24..26].copy_from_slice(&1u16.to_be_bytes());
    pkt[26..28].copy_from_slice(&1u16.to_be_bytes());
    let mut isum: u32 = 0;
    for chunk in pkt[20..28].chunks_exact(2) {
        isum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (isum >> 16) != 0 {
        isum = (isum & 0xffff) + (isum >> 16);
    }
    let icsum = !(isum as u16);
    pkt[22..24].copy_from_slice(&icsum.to_be_bytes());
    pkt
}

#[tokio::test(flavor = "multi_thread")]
async fn lazy_tunnel_dials_on_first_packet_replays_burst_and_reaps_idle() {
    use std::sync::atomic::Ordering;

    use easytier_core::host::packet::HostPacket;
    use easytier_iroh::bundle_sync::{LazyTunnelController, LazyTunnelOptions};
    use tokio_util::sync::CancellationToken;

    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
    let key_a = load_or_create_and_lock(&dir.path().join("a.key")).unwrap();
    let key_b = load_or_create_and_lock(&dir.path().join("b.key")).unwrap();
    let (id_a, id_b) = (key_a.endpoint_id(), key_b.endpoint_id());

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: DEFAULT_NETWORK_NAME.to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "lazy-a".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.11.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "lazy-b".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.11.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["device:lazy-a".to_owned()],
                dst: vec!["device:lazy-b".to_owned()],
                proto: PolicyProto::Icmp.into(),
                ports: Vec::new(),
            }],
        },
        dns: Default::default(),
        expires_at: None,
    };
    let b1 = SignedBundle::sign(&payload, &admin).unwrap();
    let path_a = dir.path().join("a.signed");
    let path_b = dir.path().join("b.signed");
    std::fs::write(&path_a, b1.raw_bytes()).unwrap();
    std::fs::write(&path_b, b1.raw_bytes()).unwrap();

    let store_a = Arc::new(BundleStore::load(admin.public(), path_a.clone(), None).unwrap());
    let store_b = Arc::new(BundleStore::load(admin.public(), path_b.clone(), None).unwrap());

    let mk_cfg = |key_file: &str, bundle_path: std::path::PathBuf| NodeConfig {
        hostname: String::new(),
        virtual_ipv4: None,
        key_path: dir.path().join(key_file),
        extra_key_paths: Vec::new(),
        admin_pubkey: Some(admin.public()),
        bundle_path: Some(bundle_path),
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
        dns_tld: None,
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        tunnel_mode: TunnelPoolMode::Lazy,
        max_inactive_tunnels: 4,
        idle_tunnel_timeout_secs: 60,
        peers: Vec::new(),
    };
    let cfg_a = mk_cfg("a.key", path_a);
    let cfg_b = mk_cfg("b.key", path_b);

    let res_a = cfg_a.resolve_with_bundle(id_a, &b1).unwrap();
    let res_b = cfg_b.resolve_with_bundle(id_b, &b1).unwrap();
    assert!(res_a.lazy_active);
    assert!(res_a.dial_peers.is_empty());
    assert!(res_b.dial_peers.is_empty());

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
    let guard_a = Arc::new(MeshGuard::new(id_a, pol.clone()));
    let guard_b = Arc::new(MeshGuard::new(id_b, pol));
    let rt_a = BundleRuntime::new(
        id_a,
        iroh_a.clone(),
        store_a,
        guard_a.clone(),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_a.allowlist().clone(),
        )),
    );
    let rt_b = BundleRuntime::new(
        id_b,
        iroh_b.clone(),
        store_b,
        guard_b.clone(),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_b.allowlist().clone(),
        )),
    );

    let inst_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_a, rt_a.clone()))
        .create(cfg_a.to_bundle_easytier_config(id_a, &res_a).unwrap(), ())
        .unwrap();
    let inst_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_b, rt_b.clone()))
        .create(cfg_b.to_bundle_easytier_config(id_b, &res_b).unwrap(), ())
        .unwrap();

    let cancel = CancellationToken::new();
    let opts = LazyTunnelOptions {
        mode: TunnelPoolMode::Lazy,
        mglru: MglruConfig::from_limits(4, Duration::from_secs(60)),
        exit_node_ip: None,
        exit_routes: Vec::new(),
    };
    let ctrl_a = LazyTunnelController::attach(&rt_a, &inst_a, opts.clone(), cancel.clone()).await;
    let ctrl_b = LazyTunnelController::attach(&rt_b, &inst_b, opts, cancel.clone()).await;

    inst_a.start().await.unwrap();
    inst_b.start().await.unwrap();

    // At startup in Lazy mode, neither side has connectors or live QUIC tunnels.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(inst_a.list_connectors().is_empty());
    assert!(inst_b.list_connectors().is_empty());
    assert!(rt_a.registry().live_connections().is_empty());
    assert_eq!(ctrl_a.active_pool_len(), 0);

    // Inject ONE outbound IPv4 ICMP packet from A -> B; LazyTunnelController must
    // dial B on demand AND replay the queued packet once EasyTier routes it!
    let icmp_pkt = build_test_icmp_echo_v4([10, 77, 11, 1], [10, 77, 11, 2]);
    inst_a
        .packet_plane()
        .send_local_ip_packet(HostPacket::copy_from_payload(&icmp_pkt))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let connected = rt_a
                .registry()
                .live_connections()
                .iter()
                .any(|(p, _)| *p == id_b);
            let delivered = guard_b.stats().allowed_data.load(Ordering::Relaxed) >= 1;
            if connected && delivered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("lazy tunnel did not dial and replay initial packet to B in time");
    assert_eq!(ctrl_a.active_pool_len(), 1);
    assert_eq!(ctrl_b.active_pool_len(), 1);

    // Deterministic idle reap tears down connector and closes QUIC tunnel cleanly.
    let evicted = ctrl_a.reap_at(std::time::Instant::now() + Duration::from_secs(120));
    assert_eq!(evicted, vec![id_b]);
    assert!(inst_a.list_connectors().is_empty());
    assert!(rt_a.registry().live_connections().is_empty());
    assert_eq!(ctrl_a.active_pool_len(), 0);

    cancel.cancel();
    inst_b.stop().await;
    inst_a.stop().await;
    iroh_b.close().await;
    iroh_a.close().await;
}

async fn push_raw_provisional_bundle(
    client_ep: &Endpoint,
    server_addr: iroh::EndpointAddr,
    bundle_bytes: &[u8],
) -> iroh::endpoint::ConnectionError {
    let conn = client_ep
        .connect(server_addr, BUNDLE_ALPN)
        .await
        .expect("provisional BUNDLE_ALPN connect should succeed");
    let mut send = conn.open_uni().await.unwrap();
    let len_buf = (bundle_bytes.len() as u32).to_be_bytes();
    let _ = send.write_all(&len_buf).await;
    let _ = send.write_all(bundle_bytes).await;
    let _ = send.finish();
    // Server must NOT leak its bundle to an unauthenticated/rejected provisional peer.
    let recv_probe = tokio::time::timeout(Duration::from_millis(150), conn.accept_uni()).await;
    assert!(
        !matches!(recv_probe, Ok(Ok(_))),
        "server leaked an outbound bundle stream to an unverified provisional peer!"
    );
    tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("rejected provisional connection did not close")
}

#[tokio::test(flavor = "multi_thread")]
async fn newly_invited_peer_self_bootstraps_via_provisional_bundle_and_forgers_are_rejected() {
    use easytier_iroh::bundle_sync::attach_instance_dial_sync;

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
                       signer: &SecretKey,
                       addr_a: Option<std::net::SocketAddr>,
                       addr_b: Option<std::net::SocketAddr>,
                       addr_c: Option<std::net::SocketAddr>,
                       include_c: bool| {
        let mut devices = vec![
            BundleDevice {
                name: "node-a".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.12.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: addr_a.into_iter().collect(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "node-b".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.12.2".parse().unwrap(),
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
                ipv4: "10.77.12.3".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: addr_c.into_iter().collect(),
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
                    proto: PolicyProto::Icmp.into(),
                    ports: Vec::new(),
                }],
            },
            dns: Default::default(),
            expires_at: None,
        };
        SignedBundle::sign(&payload, signer).unwrap()
    };

    // A and B start on serial 1 (completely unaware of C).
    let b1 = make_bundle(1, &admin, None, None, None, false);
    let path_a = dir.path().join("a.signed");
    let path_b = dir.path().join("b.signed");
    std::fs::write(&path_a, b1.raw_bytes()).unwrap();
    std::fs::write(&path_b, b1.raw_bytes()).unwrap();
    let store_a = Arc::new(BundleStore::load(admin.public(), path_a.clone(), None).unwrap());
    let store_b = Arc::new(BundleStore::load(admin.public(), path_b.clone(), None).unwrap());

    let mk_cfg = |key_file: &str, bundle_path: std::path::PathBuf| NodeConfig {
        hostname: String::new(),
        virtual_ipv4: None,
        key_path: dir.path().join(key_file),
        extra_key_paths: Vec::new(),
        admin_pubkey: Some(admin.public()),
        bundle_path: Some(bundle_path),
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
        dns_tld: None,
        accept_routes: true,
        use_exit_node: None,
        exit_routes: Vec::new(),
        status_socket_path: None,
        tunnel_mode: TunnelPoolMode::Auto,
        max_inactive_tunnels: DEFAULT_MAX_INACTIVE_TUNNELS,
        idle_tunnel_timeout_secs: DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS,
        peers: Vec::new(),
    };

    let cfg_a = mk_cfg("a.key", path_a);
    let cfg_b = mk_cfg("b.key", path_b);
    let res_a = cfg_a.resolve_with_bundle(id_a, &b1).unwrap();
    let res_b = cfg_b.resolve_with_bundle(id_b, &b1).unwrap();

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

    let pol1 = Arc::new(CompiledPolicy::compile(b1.payload()).unwrap());
    let rt_a = BundleRuntime::new(
        id_a,
        iroh_a.clone(),
        store_a.clone(),
        Arc::new(MeshGuard::new(id_a, pol1.clone())),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_a.allowlist().clone(),
        )),
    );
    let rt_b = BundleRuntime::new(
        id_b,
        iroh_b.clone(),
        store_b.clone(),
        Arc::new(MeshGuard::new(id_b, pol1)),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_b.allowlist().clone(),
        )),
    );

    let inst_a = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_a, rt_a.clone()))
        .create(cfg_a.to_bundle_easytier_config(id_a, &res_a).unwrap(), ())
        .unwrap();
    let inst_b = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_b, rt_b.clone()))
        .create(cfg_b.to_bundle_easytier_config(id_b, &res_b).unwrap(), ())
        .unwrap();
    attach_instance_dial_sync(&rt_a, &inst_a);
    attach_instance_dial_sync(&rt_b, &inst_b);

    inst_a.start().await.unwrap();
    inst_b.start().await.unwrap();

    // Wait for A <-> B to peer on serial 1.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if rt_a
                .registry()
                .live_connections()
                .iter()
                .any(|(p, _)| *p == id_b)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("A and B did not peer on serial 1");

    let target_a = iroh::EndpointAddr::new(id_a).with_ip_addr(addr_a);
    let mk_outsider = || async {
        Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap()
    };

    // 1. Forged bundle (wrong admin key) is rejected with CODE_PEER_NOT_ALLOWED & zero leak.
    let forger = mk_outsider().await;
    let forged_b2 = make_bundle(2, &rogue_admin, Some(addr_a), Some(addr_b), None, true);
    let close_forged =
        push_raw_provisional_bundle(&forger, target_a.clone(), forged_b2.raw_bytes()).await;
    assert!(matches!(
        close_forged,
        iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
            if f.error_code == CODE_PEER_NOT_ALLOWED
    ));
    assert_eq!(store_a.current().serial(), 1);
    forger.close().await;

    // 2. Valid admin-signed serial 2 bundle presented by an UNLISTED outsider (not C!) is rejected.
    let b2_for_c = make_bundle(2, &admin, Some(addr_a), Some(addr_b), None, true);
    let impostor = mk_outsider().await;
    let close_impostor =
        push_raw_provisional_bundle(&impostor, target_a.clone(), b2_for_c.raw_bytes()).await;
    assert!(matches!(
        close_impostor,
        iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
            if f.error_code == CODE_PEER_NOT_ALLOWED
    ));
    assert_eq!(store_a.current().serial(), 1);
    impostor.close().await;

    // 3. Stale serial 1 bundle presented by an unlisted peer is rejected.
    let stale_peer = mk_outsider().await;
    let close_stale = push_raw_provisional_bundle(&stale_peer, target_a, b1.raw_bytes()).await;
    assert!(matches!(
        close_stale,
        iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
            if f.error_code == CODE_PEER_NOT_ALLOWED
    ));
    assert_eq!(store_a.current().serial(), 1);
    stale_peer.close().await;

    // 4. Now newly enrolled C boots ONLY with its own copy of serial 2 (NEVER copied to A or B!).
    let path_c = dir.path().join("c.signed");
    std::fs::write(&path_c, b2_for_c.raw_bytes()).unwrap();
    let store_c = Arc::new(BundleStore::load(admin.public(), path_c.clone(), None).unwrap());
    let cfg_c = mk_cfg("c.key", path_c);
    let res_c = cfg_c.resolve_with_bundle(id_c, &b2_for_c).unwrap();
    let iroh_c =
        IrohEndpoint::bind(cfg_c.to_bundle_endpoint_config(key_c.secret_key().clone(), &res_c))
            .await
            .unwrap();
    iroh_c.set_peer_addrs(id_a, &[addr_a]);
    iroh_c.set_peer_addrs(id_b, &[addr_b]);

    let pol2 = Arc::new(CompiledPolicy::compile(b2_for_c.payload()).unwrap());
    let rt_c = BundleRuntime::new(
        id_c,
        iroh_c.clone(),
        store_c,
        Arc::new(MeshGuard::new(id_c, pol2)),
        Arc::new(ConnectionRegistry::with_allowlist(
            iroh_c.allowlist().clone(),
        )),
    );
    let inst_c = NativeInstanceFactory::new(CoreProcessRuntime::new())
        .with_external_transport(build_guarded_external_transport(&iroh_c, rt_c.clone()))
        .create(cfg_c.to_bundle_easytier_config(id_c, &res_c).unwrap(), ())
        .unwrap();
    attach_instance_dial_sync(&rt_c, &inst_c);
    inst_c.start().await.unwrap();

    // C self-introduces over irohnet/bundle/1 to A; A verifies, admits C, and gossips serial 2 to B!
    rt_c.sync_with_peer(id_a).await.unwrap();

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let a_ok = store_a.current().serial() == 2
                && rt_a
                    .registry()
                    .live_connections()
                    .iter()
                    .any(|(p, _)| *p == id_c);
            let b_ok = store_b.current().serial() == 2
                && rt_b
                    .registry()
                    .live_connections()
                    .iter()
                    .any(|(p, _)| *p == id_c);
            if a_ok && b_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("newly invited peer C did not self-bootstrap into A and B automatically");

    inst_c.stop().await;
    inst_b.stop().await;
    inst_a.stop().await;
    iroh_c.close().await;
    iroh_b.close().await;
    iroh_a.close().await;
}
