use easytier_core::config::toml::{ConfigLoader as _, PeerConfig};
use easytier_proto::common::CompressionAlgoPb;
use iroh::SecretKey;

use super::*;
use crate::{
    BUNDLE_ALPN,
    bundle::{BUNDLE_FORMAT_VERSION, BundleDevice, BundlePayload, PolicySpec},
    endpoint_url,
};

#[test]
fn parses_node_toml_and_generates_locked_down_easytier_config() {
    let local_id = SecretKey::generate().public();
    let peer_id = SecretKey::generate().public();
    let toml_str = format!(
        r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/irohnet-test/device.key"
relay_urls = ["https://relay.example.invalid"]
exclude_cidrs = ["100.64.0.0/10"]

[[peers]]
name = "self-entry"
endpoint_id = "{local_id}"

[[peers]]
name = "laptop"
endpoint_id = "{peer_id}"
direct_addrs = ["127.0.0.1:41641"]

[[peers]]
name = "laptop-dup"
endpoint_id = "{peer_id}"
"#
    );

    let node = NodeConfig::from_toml_str(&toml_str).unwrap();
    assert!(!node.is_bundle_mode());
    assert_eq!(node.mtu, DEFAULT_MESH_MTU);
    assert_eq!(node.network_name, DEFAULT_NETWORK_NAME);
    assert_eq!(node.relay_urls.len(), 1);
    let ep_cfg = node.to_endpoint_config(SecretKey::generate()).unwrap();
    assert_eq!(
        ep_cfg.excluded_cidrs,
        vec![
            "10.77.0.0/16".parse::<IpCidr>().unwrap(),
            "100.64.0.0/10".parse::<IpCidr>().unwrap(),
        ]
    );

    let et = node.to_easytier_config(local_id).unwrap();
    assert_eq!(
        et.get_listeners(),
        Some(vec![endpoint_url(local_id).unwrap()])
    );
    assert_eq!(
        et.get_peers(),
        vec![PeerConfig {
            uri: endpoint_url(peer_id).unwrap(),
            peer_public_key: None,
        }]
    );
    assert_eq!(et.get_ipv4(), Some("10.77.0.1/16".parse().unwrap()));
    assert!(!et.get_dhcp());
    assert_eq!(et.get_stun_servers(), Some(Vec::new()));
    assert_eq!(et.get_stun_servers_v6(), Some(Vec::new()));
    assert_eq!(et.get_tcp_stun_servers(), Some(Vec::new()));

    let flags = et.get_flags();
    assert_eq!(flags.mtu, 1120);
    assert!(!flags.enable_encryption);
    assert_eq!(flags.data_compress_algo, CompressionAlgoPb::None as i32);
    assert!(!flags.enable_ipv6);
    assert!(flags.disable_p2p);
    assert!(flags.disable_udp_hole_punching);
    assert!(flags.disable_tcp_hole_punching);
    assert!(flags.disable_upnp);
    assert!(flags.p2p_only);
    assert!(flags.disable_relay_data);
    assert!(!flags.enable_kcp_proxy);
    assert!(flags.disable_kcp_input);
    assert!(!flags.enable_quic_proxy);
    assert!(flags.disable_quic_input);
}

#[test]
fn rejects_invalid_mtu_and_empty_hostname() {
    let bad_mtu = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
mtu = 5000
"#;
    assert!(NodeConfig::from_toml_str(bad_mtu).is_err());

    let empty_host = r#"
hostname = "   "
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
"#;
    assert!(NodeConfig::from_toml_str(empty_host).is_err());
}

#[test]
fn validates_relay_only_and_require_relay_v3_options() {
    let no_relays = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
"#;
    assert!(NodeConfig::from_toml_str(no_relays).is_err());

    let with_bind = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
bind_addr = "0.0.0.0:41641"
relay_urls = ["https://relay.example.invalid"]
"#;
    assert!(NodeConfig::from_toml_str(with_bind).is_err());

    let v3_no_relays = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
require_relay_v3 = true
"#;
    assert!(NodeConfig::from_toml_str(v3_no_relays).is_err());

    let ok = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
relay_only = true
require_relay_v3 = true
relay_urls = ["https://relay.example.invalid"]
"#;
    let cfg = NodeConfig::from_toml_str(ok).unwrap();
    let ep_cfg = cfg.to_endpoint_config(SecretKey::generate()).unwrap();
    assert!(ep_cfg.disable_ip_transports);
    assert!(ep_cfg.require_relay_v3);
}

#[test]
fn bundle_mode_resolves_identity_and_refuses_unenrolled_device() {
    let admin = SecretKey::generate();
    let local_key = SecretKey::generate();
    let peer_key = SecretKey::generate();
    let unlisted_key = SecretKey::generate();

    // Half-configured bundle mode must be rejected.
    let half = format!(
        "key_path = \"/tmp/device.key\"\nadmin_pubkey = \"{}\"\n",
        admin.public()
    );
    assert!(NodeConfig::from_toml_str(&half).is_err());

    let raw = format!(
        "key_path = \"/tmp/device.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/bundle.signed\"\n",
        admin.public()
    );
    let cfg = NodeConfig::from_toml_str(&raw).unwrap();
    assert!(cfg.is_bundle_mode());

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 3,
        network_name: "private-mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec!["https://relay.example.invalid/".parse().unwrap()],
        devices: vec![
            BundleDevice {
                name: "arm".to_owned(),
                endpoint_id: local_key.public(),
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "intel".to_owned(),
                endpoint_id: peer_key.public(),
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                exit_node: true,
            },
        ],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let signed = SignedBundle::sign(&payload, &admin).unwrap();

    let resolved = cfg
        .resolve_with_bundle(local_key.public(), &signed)
        .unwrap();
    assert_eq!(resolved.hostname, "arm");
    assert_eq!(resolved.virtual_ipv4, "10.77.0.1/16".parse().unwrap());
    assert_eq!(resolved.peers.len(), 1);

    let ep_cfg = cfg.to_bundle_endpoint_config(local_key.clone(), &resolved);
    assert_eq!(ep_cfg.extra_alpns, vec![BUNDLE_ALPN.to_vec()]);
    assert!(
        ep_cfg
            .excluded_cidrs
            .contains(&"198.51.100.0/24".parse().unwrap())
    );

    let et_client = cfg
        .to_bundle_easytier_config(local_key.public(), &resolved)
        .unwrap();
    assert_eq!(
        et_client.get_routes(),
        Some(vec!["198.51.100.0/24".parse().unwrap()])
    );
    assert!(!et_client.get_flags().enable_exit_node);
    assert!(et_client.get_flags().relay_network_whitelist.is_empty());
    assert!(!et_client.get_flags().relay_all_peer_rpc);
    assert!(!et_client.get_flags().accept_dns);

    // Router side enables proxy_cidrs + enable_exit_node + use_smoltcp.
    let res_router = cfg.resolve_with_bundle(peer_key.public(), &signed).unwrap();
    let et_router = cfg
        .to_bundle_easytier_config(peer_key.public(), &res_router)
        .unwrap();
    assert_eq!(et_router.get_proxy_cidrs().len(), 1);
    assert!(et_router.get_flags().enable_exit_node);
    assert!(et_router.get_flags().use_smoltcp);

    // Selecting an exit node WITHOUT explicit exit_routes must fail closed
    // so iroh's own underlay sockets are not blackholed by /1 routes.
    let mut cfg_exit_default = cfg.clone();
    cfg_exit_default.use_exit_node = Some("intel".to_owned());
    assert!(
        cfg_exit_default
            .resolve_with_bundle(local_key.public(), &signed)
            .is_err()
    );

    // Selecting an authorized exit node with explicit non-underlay exit_routes works.
    let mut cfg_exit = cfg.clone();
    cfg_exit.use_exit_node = Some("intel".to_owned());
    cfg_exit.exit_routes = vec!["203.0.113.0/24".parse().unwrap()];
    let res_exit = cfg_exit
        .resolve_with_bundle(local_key.public(), &signed)
        .unwrap();
    assert_eq!(res_exit.exit_node_ip, Some("10.77.0.2".parse().unwrap()));
    let et_exit = cfg_exit
        .to_bundle_easytier_config(local_key.public(), &res_exit)
        .unwrap();
    assert!(et_exit.get_flags().private_mode);
    assert_eq!(
        et_exit.get_exit_nodes(),
        vec![std::net::IpAddr::V4("10.77.0.2".parse().unwrap())]
    );

    // exit_routes overlapping advertised peer_routes must fail closed.
    let mut cfg_overlap = cfg.clone();
    cfg_overlap.use_exit_node = Some("intel".to_owned());
    cfg_overlap.exit_routes = vec!["198.51.100.0/25".parse().unwrap()];
    assert!(
        cfg_overlap
            .resolve_with_bundle(local_key.public(), &signed)
            .is_err()
    );

    // Selecting a non-exit device must fail closed.
    let mut cfg_bad_exit = cfg.clone();
    cfg_bad_exit.use_exit_node = Some("arm".to_owned());
    cfg_bad_exit.exit_routes = vec!["203.0.113.0/24".parse().unwrap()];
    assert!(
        cfg_bad_exit
            .resolve_with_bundle(peer_key.public(), &signed)
            .is_err()
    );

    // Unlisted local device must be refused.
    let err = cfg
        .resolve_with_bundle(unlisted_key.public(), &signed)
        .unwrap_err()
        .to_string();
    assert!(err.contains("not enrolled"), "{err}");
}

#[test]
fn validates_loopback_dns_listen_addr_and_tld() {
    let bad_ip = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
dns_listen_addr = "0.0.0.0:10053"
"#;
    assert!(NodeConfig::from_toml_str(bad_ip).is_err());

    let bad_tld = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
dns_tld = "bad.tld"
"#;
    assert!(NodeConfig::from_toml_str(bad_tld).is_err());

    let ok = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
dns_listen_addr = "127.0.0.1:10053"
dns_tld = "mesh"
"#;
    let cfg = NodeConfig::from_toml_str(ok).unwrap();
    assert_eq!(
        cfg.dns_listen_addr,
        Some("127.0.0.1:10053".parse().unwrap())
    );
    assert_eq!(cfg.dns_tld.as_deref(), Some("mesh"));
}

#[test]
fn rejects_unknown_fields_invalid_exit_routes_and_blocks_static_ospf_routes() {
    let typo_toml = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
require_v3 = true
"#;
    assert!(NodeConfig::from_toml_str(typo_toml).is_err());

    let ok_static = r#"
hostname = "mini"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/device.key"
exclude_cidrs = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
"#;
    let cfg = NodeConfig::from_toml_str(ok_static).unwrap();
    let et = cfg
        .to_easytier_config(SecretKey::generate().public())
        .unwrap();
    assert_eq!(
        et.get_routes(),
        Some(Vec::new()),
        "static mode must pin routes = Some([]) to block rogue OSPF OS routes"
    );

    // exit_routes without use_exit_node must fail closed in resolve_with_bundle.
    let admin = SecretKey::generate();
    let local_key = SecretKey::generate();
    let peer_key = SecretKey::generate();
    let payload = BundlePayload {
        version: 1,
        serial: 1,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec![],
        devices: vec![
            BundleDevice {
                name: "arm".to_owned(),
                endpoint_id: local_key.public(),
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec![],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
            BundleDevice {
                name: "exit".to_owned(),
                endpoint_id: peer_key.public(),
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: vec![],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: true,
            },
        ],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let signed = SignedBundle::sign(&payload, &admin).unwrap();

    let mut cfg_orphan = NodeConfig::from_toml_str(&format!(
        r#"
key_path = "/tmp/device.key"
admin_pubkey = "{}"
bundle_path = "/tmp/bundle.signed"
exit_routes = ["203.0.113.0/24"]
"#,
        admin.public()
    ))
    .unwrap();
    assert!(
        cfg_orphan
            .resolve_with_bundle(local_key.public(), &signed)
            .is_err()
    );

    // exit_routes overlapping mesh subnet must be rejected.
    cfg_orphan.use_exit_node = Some("exit".to_owned());
    cfg_orphan.exit_routes = vec!["10.77.1.0/24".parse().unwrap()];
    assert!(
        cfg_orphan
            .resolve_with_bundle(local_key.public(), &signed)
            .is_err()
    );

    // Valid custom exit_route must be added to excluded_cidrs to prevent routing loops.
    cfg_orphan.exit_routes = vec!["203.0.113.0/24".parse().unwrap()];
    let resolved = cfg_orphan
        .resolve_with_bundle(local_key.public(), &signed)
        .unwrap();
    let ep_cfg = cfg_orphan.to_bundle_endpoint_config(local_key, &resolved);
    assert!(
        ep_cfg
            .excluded_cidrs
            .contains(&"203.0.113.0/24".parse().unwrap())
    );
}

#[test]
fn validates_extra_key_paths_and_excludes_cohosted_siblings() {
    let admin = SecretKey::generate();
    let k1 = SecretKey::generate();
    let k2 = SecretKey::generate();
    let remote = SecretKey::generate();

    // extra_key_paths requires bundle mode.
    let static_err = r#"
hostname = "host-a"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/k1.key"
extra_key_paths = ["/tmp/k2.key"]
"#;
    assert!(NodeConfig::from_toml_str(static_err).is_err());

    // Duplicate key path must be rejected.
    let dup_err = format!(
        r#"
key_path = "/tmp/k1.key"
extra_key_paths = ["/tmp/k1.key"]
admin_pubkey = "{}"
bundle_path = "/tmp/bundle.signed"
no_tun = true
"#,
        admin.public()
    );
    assert!(NodeConfig::from_toml_str(&dup_err).is_err());

    // Valid multi-key bundle config excludes sibling IDs from outbound peers.
    let ok_toml = format!(
        r#"
key_path = "/tmp/k1.key"
extra_key_paths = ["/tmp/k2.key"]
admin_pubkey = "{}"
bundle_path = "/tmp/bundle.signed"
dev_name = "utun9"
"#,
        admin.public()
    );
    let cfg = NodeConfig::from_toml_str(&ok_toml).unwrap();
    assert_eq!(cfg.all_key_paths().len(), 2);
    assert_eq!(cfg.effective_dev_name().as_deref(), Some("utun9"));

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "corp".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec![],
        devices: vec![
            BundleDevice {
                name: "svc-a".to_owned(),
                endpoint_id: k1.public(),
                ipv4: "10.77.0.10".parse().unwrap(),
                tags: vec!["services".to_owned()],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
            BundleDevice {
                name: "svc-b".to_owned(),
                endpoint_id: k2.public(),
                ipv4: "10.77.0.11".parse().unwrap(),
                tags: vec!["services".to_owned()],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
            BundleDevice {
                name: "client".to_owned(),
                endpoint_id: remote.public(),
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["workstations".to_owned()],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
        ],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let signed = SignedBundle::sign(&payload, &admin).unwrap();

    let resolved = cfg
        .resolve_with_bundle_excluding(k1.public(), &signed, &[k2.public()], false)
        .unwrap();
    assert_eq!(resolved.peers.len(), 1);
    assert_eq!(resolved.peers[0].endpoint_id, remote.public());
    assert!(
        resolved.dial_peers.is_empty(),
        "empty policy must not schedule EasyTier outbound dials"
    );
}

#[test]
fn resolve_with_bundle_scopes_easytier_dial_peers_to_policy_while_keeping_full_gossip_allowlist() {
    use crate::bundle::{PolicyProto, PolicyRuleSpec, PortRange};

    let admin = SecretKey::generate();
    let k_a = SecretKey::generate();
    let k_b = SecretKey::generate();
    let k_c = SecretKey::generate();
    let raw = format!(
        "key_path = \"/tmp/a.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/b.signed\"\n",
        admin.public()
    );
    let cfg = NodeConfig::from_toml_str(&raw).unwrap();
    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec!["https://relay.example.invalid/".parse().unwrap()],
        devices: vec![
            BundleDevice {
                name: "node-a".to_owned(),
                endpoint_id: k_a.public(),
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "node-b".to_owned(),
                endpoint_id: k_b.public(),
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "node-c".to_owned(),
                endpoint_id: k_c.public(),
                ipv4: "10.77.0.3".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![PolicyRuleSpec {
                src: vec!["device:node-a".to_owned()],
                dst: vec!["device:node-b".to_owned()],
                proto: PolicyProto::Tcp.into(),
                ports: vec![PortRange::Range { start: 22, end: 22 }],
            }],
        },
        dns: Default::default(),
        expires_at: None,
    };
    let signed = SignedBundle::sign(&payload, &admin).unwrap();

    let res_a = cfg.resolve_with_bundle(k_a.public(), &signed).unwrap();
    assert_eq!(res_a.peers.len(), 2, "all members remain in gossip lookup");
    assert_eq!(res_a.dial_peers.len(), 1, "only node-b is policy-permitted");
    assert_eq!(res_a.dial_peers[0].endpoint_id, k_b.public());

    let ep_a = cfg.to_bundle_endpoint_config(k_a.clone(), &res_a);
    assert_eq!(ep_a.peers.len(), 2);
    let et_a = cfg.to_bundle_easytier_config(k_a.public(), &res_a).unwrap();
    assert_eq!(et_a.get_peers().len(), 1);
    assert_eq!(
        et_a.get_peers()[0].uri.host_str(),
        Some(k_b.public().to_string().as_str())
    );

    let res_c = cfg.resolve_with_bundle(k_c.public(), &signed).unwrap();
    assert_eq!(res_c.peers.len(), 2);
    assert!(res_c.dial_peers.is_empty());
    let et_c = cfg.to_bundle_easytier_config(k_c.public(), &res_c).unwrap();
    assert!(et_c.get_peers().is_empty());

    // Explicit lazy mode starts with 0 EasyTier connectors even when policy permits peers.
    let mut lazy_cfg = cfg.clone();
    lazy_cfg.tunnel_mode = TunnelPoolMode::Lazy;
    let res_lazy = lazy_cfg.resolve_with_bundle(k_a.public(), &signed).unwrap();
    assert!(res_lazy.lazy_active);
    assert_eq!(res_lazy.policy_peers.len(), 1);
    assert!(res_lazy.dial_peers.is_empty());
    let et_lazy = lazy_cfg
        .to_bundle_easytier_config(k_a.public(), &res_lazy)
        .unwrap();
    assert!(et_lazy.get_peers().is_empty());

    // max_inactive_tunnels = 0 is valid (close idle tunnels promptly), legacy alias
    // `max_active_tunnels` still parses, and idle_tunnel_timeout_secs < 10 is rejected.
    let zero_inactive = format!(
        "key_path = \"/tmp/a.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/b.signed\"\nmax_inactive_tunnels = 0\n",
        admin.public()
    );
    assert_eq!(
        NodeConfig::from_toml_str(&zero_inactive)
            .unwrap()
            .max_inactive_tunnels,
        0
    );
    let legacy_alias = format!(
        "key_path = \"/tmp/a.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/b.signed\"\nmax_active_tunnels = 16\n",
        admin.public()
    );
    assert_eq!(
        NodeConfig::from_toml_str(&legacy_alias)
            .unwrap()
            .max_inactive_tunnels,
        16
    );
    let bad_idle = format!(
        "key_path = \"/tmp/a.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/b.signed\"\nidle_tunnel_timeout_secs = 5\n",
        admin.public()
    );
    assert!(NodeConfig::from_toml_str(&bad_idle).is_err());

    // NodeConfig Debug must redact relay_auth_token.
    let mut secret_cfg = cfg;
    secret_cfg.relay_auth_token = Some("super-secret-bearer-token-value".to_owned());
    let dbg = format!("{secret_cfg:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("super-secret-bearer-token-value"));
}
