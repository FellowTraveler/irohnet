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
                proto: PolicyProto::Tcp,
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
                proto: PolicyProto::Icmp,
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
                proto: PolicyProto::Tcp,
                ports: vec![PortRange::Range { start: 80, end: 80 }],
            },
            PolicyRuleSpec {
                src: vec!["device:arm".to_owned()],
                dst: vec!["exit".to_owned()],
                proto: PolicyProto::Tcp,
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
