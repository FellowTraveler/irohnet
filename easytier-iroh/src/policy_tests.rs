use iroh::SecretKey;

use super::*;
use crate::bundle::{BUNDLE_FORMAT_VERSION, BundleDevice, PolicyRuleSpec, PolicySpec};

fn test_bundle(id_a: EndpointId, id_b: EndpointId, rules: Vec<PolicyRuleSpec>) -> BundlePayload {
    BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "arm".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["admin".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "intel".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: vec!["workstation".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                exit_node: true,
            },
        ],
        policy: PolicySpec { rules },
        dns: Default::default(),
        expires_at: None,
    }
}

#[test]
fn empty_policy_denies_all_traffic_by_default() {
    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();
    let policy = CompiledPolicy::compile(&test_bundle(a, b, Vec::new())).unwrap();

    assert!(!policy.allows(a, b, IpProto::Tcp, Some(22)));
    assert!(!policy.allows(a, b, IpProto::Udp, Some(53)));
    assert!(!policy.allows(a, b, IpProto::Icmp, None));
}

#[test]
fn evaluates_device_tag_port_ranges_and_directionality() {
    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();
    let outsider = SecretKey::generate().public();
    let payload = test_bundle(
        a,
        b,
        vec![
            PolicyRuleSpec {
                src: vec!["tag:admin".to_owned()],
                dst: vec!["device:intel".to_owned()],
                proto: PolicyProto::Tcp.into(),
                ports: vec![
                    PortRange::Range { start: 22, end: 22 },
                    PortRange::Range {
                        start: 5900,
                        end: 5905,
                    },
                ],
            },
            PolicyRuleSpec {
                src: vec!["*".to_owned()],
                dst: vec!["*".to_owned()],
                proto: PolicyProto::Icmp.into(),
                ports: Vec::new(),
            },
        ],
    );
    let policy = CompiledPolicy::compile(&payload).unwrap();

    assert!(policy.allows(a, b, IpProto::Tcp, Some(22)));
    assert!(policy.allows(a, b, IpProto::Tcp, Some(5900)));
    assert!(policy.allows(a, b, IpProto::Tcp, Some(5905)));
    assert!(!policy.allows(a, b, IpProto::Tcp, Some(80)));
    assert!(!policy.allows(a, b, IpProto::Udp, Some(22)));
    // Reverse direction is NOT allowed by the rule (handled by conntrack for replies).
    assert!(!policy.allows(b, a, IpProto::Tcp, Some(22)));
    // ICMP allowed both ways.
    assert!(policy.allows(a, b, IpProto::Icmp, None));
    assert!(policy.allows(b, a, IpProto::Icmp, None));
    // Outsiders never allowed even with wildcard rules.
    assert!(!policy.allows(outsider, b, IpProto::Icmp, None));
    assert!(!policy.allows(a, outsider, IpProto::Icmp, None));
}

#[test]
fn evaluates_cidr_and_exit_route_selectors_deny_by_default() {
    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();
    let payload = test_bundle(
        a,
        b,
        vec![
            PolicyRuleSpec {
                src: vec!["device:arm".to_owned()],
                dst: vec!["cidr:198.51.100.0/24".to_owned()],
                proto: PolicyProto::Tcp.into(),
                ports: vec![PortRange::Range { start: 80, end: 80 }],
            },
            PolicyRuleSpec {
                src: vec!["device:arm".to_owned()],
                dst: vec!["exit".to_owned()],
                proto: PolicyProto::Tcp.into(),
                ports: vec![PortRange::Range {
                    start: 443,
                    end: 443,
                }],
            },
        ],
    );
    let policy = CompiledPolicy::compile(&payload).unwrap();

    assert!(policy.advertises_ip(&b, "198.51.100.10".parse().unwrap()));
    assert!(!policy.advertises_ip(&a, "198.51.100.10".parse().unwrap()));
    assert!(policy.is_exit_node(&b));
    assert!(!policy.is_exit_node(&a));

    assert!(policy.allows_cidr(a, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(80)));
    assert!(!policy.allows_cidr(a, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(22)));
    assert!(!policy.allows_cidr(b, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(80)));

    assert!(policy.allows_exit(a, IpProto::Tcp, Some(443)));
    assert!(!policy.allows_exit(a, IpProto::Tcp, Some(80)));
    assert!(!policy.allows_exit(b, IpProto::Tcp, Some(443)));
}

#[test]
fn policy_peers_scopes_direct_subnet_and_exit_neighbors_bidirectionally() {
    let client = SecretKey::generate().public();
    let app = SecretKey::generate().public();
    let router = SecretKey::generate().public();
    let exit_gw = SecretKey::generate().public();
    let isolated = SecretKey::generate().public();

    let payload = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![
            BundleDevice {
                name: "client".to_owned(),
                endpoint_id: client,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["ops".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "app".to_owned(),
                endpoint_id: app,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "router".to_owned(),
                endpoint_id: router,
                ipv4: "10.77.0.3".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                exit_node: false,
            },
            BundleDevice {
                name: "exit-gw".to_owned(),
                endpoint_id: exit_gw,
                ipv4: "10.77.0.4".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: true,
            },
            BundleDevice {
                name: "isolated".to_owned(),
                endpoint_id: isolated,
                ipv4: "10.77.0.5".parse().unwrap(),
                tags: Vec::new(),
                direct_addrs: Vec::new(),
                advertise_routes: vec!["203.0.113.0/24".parse().unwrap()],
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![
                PolicyRuleSpec {
                    src: vec!["tag:ops".to_owned()],
                    dst: vec!["device:app".to_owned()],
                    proto: PolicyProto::Tcp.into(),
                    ports: vec![PortRange::Range { start: 22, end: 22 }],
                },
                PolicyRuleSpec {
                    src: vec!["device:client".to_owned()],
                    dst: vec!["cidr:198.51.100.128/25".to_owned()],
                    proto: PolicyProto::Tcp.into(),
                    ports: vec![PortRange::Range {
                        start: 443,
                        end: 443,
                    }],
                },
                PolicyRuleSpec {
                    src: vec!["device:app".to_owned()],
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

    let policy = CompiledPolicy::compile(&payload).unwrap();

    // `client` talks to `app` (direct) and `router` (overlapping CIDR), not `exit_gw` or `isolated`.
    assert_eq!(policy.policy_peers(client), HashSet::from([app, router]));
    // `app` receives from `client` (return path) and talks to `exit_gw`.
    assert_eq!(policy.policy_peers(app), HashSet::from([client, exit_gw]));
    // `router` serves `client` for the overlapping subnet CIDR.
    assert_eq!(policy.policy_peers(router), HashSet::from([client]));
    // `exit_gw` serves `app`.
    assert_eq!(policy.policy_peers(exit_gw), HashSet::from([app]));
    // `isolated` has no matching rules with anyone despite advertising a disjoint CIDR.
    assert!(policy.policy_peers(isolated).is_empty());
    // Non-member returns empty set.
    let outsider = SecretKey::generate().public();
    assert!(policy.policy_peers(outsider).is_empty());
}

#[test]
fn policy_proto_array_allows_tcp_and_udp_and_validates_combinations() {
    use crate::bundle::PolicyProtos;

    let a = SecretKey::generate().public();
    let b = SecretKey::generate().public();

    // Array proto = ["tcp", "udp"] allows both TCP and UDP on port 53, denies ICMP and other ports.
    let payload = test_bundle(
        a,
        b,
        vec![PolicyRuleSpec {
            src: vec!["*".to_owned()],
            dst: vec!["device:intel".to_owned()],
            proto: PolicyProtos::from_vec(vec![PolicyProto::Tcp, PolicyProto::Udp]),
            ports: vec![PortRange::Range { start: 53, end: 53 }],
        }],
    );
    let toml_text = toml::to_string_pretty(&payload).unwrap();
    let reparsed = BundlePayload::from_toml_str(&toml_text).unwrap();
    assert_eq!(reparsed, payload);

    let policy = CompiledPolicy::compile(&reparsed).unwrap();
    assert!(policy.allows(a, b, IpProto::Tcp, Some(53)));
    assert!(policy.allows(a, b, IpProto::Udp, Some(53)));
    assert!(!policy.allows(a, b, IpProto::Tcp, Some(80)));
    assert!(!policy.allows(a, b, IpProto::Udp, Some(80)));
    assert!(!policy.allows(a, b, IpProto::Icmp, None));

    // Single proto still serializes as a plain string for wire compatibility with older nodes.
    let single = test_bundle(
        a,
        b,
        vec![PolicyRuleSpec {
            src: vec!["*".to_owned()],
            dst: vec!["device:intel".to_owned()],
            proto: PolicyProto::Tcp.into(),
            ports: vec![PortRange::Range { start: 22, end: 22 }],
        }],
    );
    let single_toml = toml::to_string_pretty(&single).unwrap();
    assert!(
        single_toml.contains("proto = \"tcp\""),
        "single proto must serialize as plain string: {single_toml}"
    );

    // Invalid combinations must fail validation: empty, duplicate, tcp+icmp, any+tcp.
    for (protos, ports) in [
        (vec![], vec![PortRange::Range { start: 53, end: 53 }]),
        (
            vec![PolicyProto::Tcp, PolicyProto::Tcp],
            vec![PortRange::Range { start: 53, end: 53 }],
        ),
        (
            vec![PolicyProto::Tcp, PolicyProto::Icmp],
            vec![PortRange::Range { start: 53, end: 53 }],
        ),
        (vec![PolicyProto::Tcp, PolicyProto::Udp], vec![]),
        (
            vec![PolicyProto::Any, PolicyProto::Tcp],
            vec![PortRange::Any],
        ),
    ] {
        let bad = test_bundle(
            a,
            b,
            vec![PolicyRuleSpec {
                src: vec!["*".to_owned()],
                dst: vec!["*".to_owned()],
                proto: PolicyProtos::from_vec(protos),
                ports,
            }],
        );
        assert!(bad.validate().is_err());
    }
}
