use std::fs;

use super::*;
use crate::hex::encode as encode_hex;

fn sample_payload(serial: u64, id_a: EndpointId, id_b: EndpointId) -> BundlePayload {
    BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec!["https://relay.example.invalid/".parse().unwrap()],
        devices: vec![
            BundleDevice {
                name: "mac-arm".to_owned(),
                endpoint_id: id_a,
                ipv4: "10.77.0.1".parse().unwrap(),
                tags: vec!["workstations".to_owned()],
                direct_addrs: Vec::new(),
                advertise_routes: Vec::new(),
                exit_node: false,
            },
            BundleDevice {
                name: "mac-intel".to_owned(),
                endpoint_id: id_b,
                ipv4: "10.77.0.2".parse().unwrap(),
                tags: vec!["workstations".to_owned()],
                direct_addrs: vec!["127.0.0.1:41641".parse().unwrap()],
                advertise_routes: Vec::new(),
                exit_node: false,
            },
        ],
        policy: PolicySpec {
            rules: vec![
                PolicyRuleSpec {
                    src: vec!["tag:workstations".to_owned()],
                    dst: vec!["device:mac-intel".to_owned()],
                    proto: PolicyProto::Tcp.into(),
                    ports: vec![
                        PortRange::Range { start: 22, end: 22 },
                        PortRange::Range {
                            start: 5900,
                            end: 5901,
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
        },
        dns: DnsConfig::default(),
        expires_at: None,
    }
}

#[test]
fn sign_and_verify_round_trips_and_rejects_tampering_or_wrong_key() {
    let admin = SecretKey::generate();
    let other_admin = SecretKey::generate();
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();

    let payload = sample_payload(1, id_a, id_b);
    let signed = SignedBundle::sign(&payload, &admin).unwrap();

    let verified = SignedBundle::verify_bytes(signed.raw_bytes(), &admin.public()).unwrap();
    assert_eq!(verified.payload(), &payload);
    assert_eq!(verified.serial(), 1);

    // Wrong admin key must fail.
    assert!(SignedBundle::verify_bytes(signed.raw_bytes(), &other_admin.public()).is_err());

    // Tampering with payload text must fail signature verification.
    let mut tampered = String::from_utf8(signed.raw_bytes().to_vec()).unwrap();
    tampered = tampered.replace("mac-intel", "mac-evil");
    assert!(SignedBundle::verify_bytes(tampered.as_bytes(), &admin.public()).is_err());

    // Signature without domain separation must not verify.
    let mut raw_sig_envelope: SignedBundleEnvelope =
        toml::from_str(std::str::from_utf8(signed.raw_bytes()).unwrap()).unwrap();
    let undomained = admin.sign(raw_sig_envelope.payload.as_bytes());
    raw_sig_envelope.signature = encode_hex(&undomained.to_bytes());
    let bad_bytes = toml::to_string(&raw_sig_envelope).unwrap().into_bytes();
    assert!(SignedBundle::verify_bytes(&bad_bytes, &admin.public()).is_err());
}

#[test]
fn rejects_oversized_and_invalid_payloads() {
    let admin = SecretKey::generate();
    let oversized = vec![b'a'; MAX_BUNDLE_BYTES + 1];
    assert!(SignedBundle::verify_bytes(&oversized, &admin.public()).is_err());

    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();

    // Duplicate IPv4.
    let mut dup_ip = sample_payload(1, id_a, id_b);
    dup_ip.devices[1].ipv4 = dup_ip.devices[0].ipv4;
    assert!(dup_ip.validate().is_err());

    // IPv4 outside subnet.
    let mut outside_ip = sample_payload(1, id_a, id_b);
    outside_ip.devices[0].ipv4 = "10.78.0.1".parse().unwrap();
    assert!(outside_ip.validate().is_err());

    // Network/broadcast address rejected.
    let mut net_ip = sample_payload(1, id_a, id_b);
    net_ip.devices[0].ipv4 = "10.77.0.0".parse().unwrap();
    assert!(net_ip.validate().is_err());

    // Serial 0 rejected.
    let zero_serial = sample_payload(0, id_a, id_b);
    assert!(zero_serial.validate().is_err());

    // TCP rule with empty ports rejected.
    let mut empty_ports = sample_payload(1, id_a, id_b);
    empty_ports.policy.rules[0].ports.clear();
    assert!(empty_ports.validate().is_err());

    // ICMP rule with ports rejected.
    let mut icmp_ports = sample_payload(1, id_a, id_b);
    icmp_ports.policy.rules[1].ports.push(PortRange::Any);
    assert!(icmp_ports.validate().is_err());

    // Unknown selector prefix rejected.
    let mut bad_sel = sample_payload(1, id_a, id_b);
    bad_sel.policy.rules[0].src = vec!["user:alice".to_owned()];
    assert!(bad_sel.validate().is_err());

    // advertise_routes overlapping mesh subnet, 0.0.0.0/0, or another device rejected.
    let mut mesh_overlap = sample_payload(1, id_a, id_b);
    mesh_overlap.devices[0].advertise_routes = vec!["10.77.1.0/24".parse().unwrap()];
    assert!(mesh_overlap.validate().is_err());

    let mut default_route = sample_payload(1, id_a, id_b);
    default_route.devices[0].advertise_routes = vec!["0.0.0.0/0".parse().unwrap()];
    assert!(default_route.validate().is_err());

    let mut peer_overlap = sample_payload(1, id_a, id_b);
    peer_overlap.devices[0].advertise_routes = vec!["192.168.50.0/24".parse().unwrap()];
    peer_overlap.devices[1].advertise_routes = vec!["192.168.50.128/25".parse().unwrap()];
    assert!(peer_overlap.validate().is_err());

    // Route selectors are allowed only in dst, not src.
    let mut src_exit = sample_payload(1, id_a, id_b);
    src_exit.policy.rules[0].src = vec!["exit".to_owned()];
    assert!(src_exit.validate().is_err());

    let mut valid_routes = sample_payload(1, id_a, id_b);
    valid_routes.devices[1].advertise_routes = vec!["192.168.50.0/24".parse().unwrap()];
    valid_routes.devices[1].exit_node = true;
    valid_routes.policy.rules.push(PolicyRuleSpec {
        src: vec!["device:mac-arm".to_owned()],
        dst: vec!["cidr:192.168.50.0/24".to_owned(), "exit".to_owned()],
        proto: PolicyProto::Any.into(),
        ports: Vec::new(),
    });
    assert!(valid_routes.validate().is_ok());
}

#[test]
fn bundle_store_enforces_monotonic_serial_across_updates_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let bundle_path = dir.path().join("bundle.signed");
    let admin = SecretKey::generate();
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();

    let b1 = SignedBundle::sign(&sample_payload(1, id_a, id_b), &admin).unwrap();
    let b2 = SignedBundle::sign(&sample_payload(2, id_a, id_b), &admin).unwrap();
    fs::write(&bundle_path, b1.raw_bytes()).unwrap();

    let store = BundleStore::load(admin.public(), bundle_path.clone(), None).unwrap();
    assert_eq!(store.current().serial(), 1);

    // Same serial is a no-op.
    assert!(matches!(
        store.apply_network_bundle(b1.raw_bytes()).unwrap(),
        ApplyOutcome::AlreadyCurrent { serial: 1 }
    ));

    // Higher serial applies and persists.
    assert!(matches!(
        store.apply_network_bundle(b2.raw_bytes()).unwrap(),
        ApplyOutcome::Applied(ref b) if b.serial() == 2
    ));
    assert_eq!(store.current().serial(), 2);

    // Replaying serial 1 at runtime is rejected as rollback.
    assert!(matches!(
        store.apply_network_bundle(b1.raw_bytes()).unwrap(),
        ApplyOutcome::RejectedRollback {
            current: 2,
            offered: 1
        }
    ));

    // Overwriting bundle.signed on disk with older valid serial 1 and restarting must fail!
    drop(store);
    fs::write(&bundle_path, b1.raw_bytes()).unwrap();
    let err = BundleStore::load(admin.public(), bundle_path.clone(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("rollback"), "{err}");

    // Restoring serial 2 allows clean restart.
    fs::write(&bundle_path, b2.raw_bytes()).unwrap();
    let reloaded = BundleStore::load(admin.public(), bundle_path, None).unwrap();
    assert_eq!(reloaded.current().serial(), 2);
}

#[test]
fn rejects_slash_zero_subnet_canonicalizes_envelope_and_inspect_is_readonly() {
    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
    let dev_a = SecretKey::generate().public();
    let dev_b = SecretKey::generate().public();

    // 0.0.0.0/0 subnet must be rejected.
    let mut bad_subnet = sample_payload(1, dev_a, dev_b);
    bad_subnet.subnet = "0.0.0.0/0".parse().unwrap();
    assert!(bad_subnet.validate().is_err());

    // Comment padding in untrusted wire bytes must be stripped by canonicalization.
    let b1 = SignedBundle::sign(&sample_payload(1, dev_a, dev_b), &admin).unwrap();
    let mut padded = b"# ".to_vec();
    padded.extend(std::iter::repeat_n(b'A', 4096));
    padded.push(b'\n');
    padded.extend_from_slice(b1.raw_bytes());
    let verified = SignedBundle::verify_bytes(&padded, &admin.public()).unwrap();
    assert!(verified.raw_bytes().len() < padded.len() - 4000);

    // BundleStore::inspect must verify without creating `.serial`.
    let bundle_path = dir.path().join("bundle.signed");
    let serial_path = BundleStore::default_serial_state_path(&bundle_path);
    fs::write(&bundle_path, b1.raw_bytes()).unwrap();
    let inspected = BundleStore::inspect(admin.public(), &bundle_path, None).unwrap();
    assert_eq!(inspected.serial(), 1);
    assert!(
        !serial_path.exists(),
        "BundleStore::inspect must not mutate disk"
    );
}

#[test]
fn dns_delegations_resolve_by_name_and_endpoint_id_and_omit_empty_dns_in_toml() {
    let admin = SecretKey::generate();
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();

    // Empty DNS section must not appear in serialized TOML (preserves v0.1.2 compatibility).
    let plain = sample_payload(1, id_a, id_b);
    let plain_toml = toml::to_string_pretty(&plain).unwrap();
    assert!(
        !plain_toml.contains("[dns"),
        "empty dns section must be omitted for backward compatibility: {plain_toml}"
    );

    // Valid delegations by device name AND by 64-hex endpoint_id, plus reverse zone.
    let mut with_dns = sample_payload(2, id_a, id_b);
    with_dns.dns = DnsConfig {
        delegations: vec![
            DnsDelegationSpec {
                zone: "ipa".to_owned(),
                devices: vec!["mac-arm".to_owned(), id_b.to_string()],
                port: DEFAULT_DELEGATION_PORT,
            },
            DnsDelegationSpec {
                zone: "77.10.in-addr.arpa".to_owned(),
                devices: vec![id_a.to_string()],
                port: 5353,
            },
        ],
    };
    let signed = SignedBundle::sign(&with_dns, &admin).unwrap();
    let verified = SignedBundle::verify_bytes(signed.raw_bytes(), &admin.public()).unwrap();
    assert_eq!(verified.payload(), &with_dns);

    // Verify TOML parsing defaults port to 53 when omitted.
    let raw_toml =
        format!("{plain_toml}\n[[dns.delegations]]\nzone = \"ipa\"\ndevices = [\"mac-arm\"]\n");
    let parsed = BundlePayload::from_toml_str(&raw_toml).unwrap();
    assert_eq!(parsed.dns.delegations.len(), 1);
    assert_eq!(parsed.dns.delegations[0].port, 53);
}

#[test]
fn dns_delegations_reject_devices_in_zone_overlaps_and_invalid_targets() {
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();
    let unknown_id = SecretKey::generate().public();

    let mk = |delegations: Vec<DnsDelegationSpec>| {
        let mut p = sample_payload(1, id_a, id_b);
        p.dns = DnsConfig { delegations };
        p
    };

    // Device directly equal to or nested inside a delegated zone must fail.
    let mut at_zone = mk(vec![DnsDelegationSpec {
        zone: "ipa".to_owned(),
        devices: vec!["mac-arm".to_owned()],
        port: 53,
    }]);
    at_zone.devices[1].name = "ipa".to_owned();
    assert!(at_zone.validate().is_err());

    let mut under_zone = mk(vec![DnsDelegationSpec {
        zone: "ipa".to_owned(),
        devices: vec!["mac-arm".to_owned()],
        port: 53,
    }]);
    under_zone.devices[1].name = "dc1.ipa".to_owned();
    assert!(under_zone.validate().is_err());

    // Sibling name that merely shares a suffix without a dot (`myipa`) is allowed.
    let mut sibling = mk(vec![DnsDelegationSpec {
        zone: "ipa".to_owned(),
        devices: vec!["mac-arm".to_owned()],
        port: 53,
    }]);
    sibling.devices[1].name = "myipa".to_owned();
    assert!(sibling.validate().is_ok());

    // Raw IP, unknown device name, unknown endpoint_id, empty list, duplicate target, port 0.
    for bad_devices in [
        vec![],
        vec!["10.77.0.1".to_owned()],
        vec!["ghost".to_owned()],
        vec![unknown_id.to_string()],
        vec!["mac-arm".to_owned(), id_a.to_string()],
        vec![" mac-arm ".to_owned()],
    ] {
        let p = mk(vec![DnsDelegationSpec {
            zone: "ipa".to_owned(),
            devices: bad_devices,
            port: 53,
        }]);
        assert!(p.validate().is_err());
    }
    assert!(
        mk(vec![DnsDelegationSpec {
            zone: "ipa".to_owned(),
            devices: vec!["mac-arm".to_owned()],
            port: 0,
        }])
        .validate()
        .is_err()
    );

    // Duplicate & overlapping forward/reverse zones must fail.
    for (z1, z2) in [
        ("ipa", "ipa"),
        ("ipa", "sub.ipa"),
        ("sub.ipa", "ipa"),
        ("77.10.in-addr.arpa", "0.77.10.in-addr.arpa"),
    ] {
        let p = mk(vec![
            DnsDelegationSpec {
                zone: z1.to_owned(),
                devices: vec!["mac-arm".to_owned()],
                port: 53,
            },
            DnsDelegationSpec {
                zone: z2.to_owned(),
                devices: vec!["mac-intel".to_owned()],
                port: 53,
            },
        ]);
        assert!(p.validate().is_err(), "{z1} vs {z2} should be rejected");
    }

    // Invalid or overly broad reverse zones must fail.
    for bad_zone in [
        "",
        "in-addr.arpa",
        "arpa",
        "ip6.arpa",
        "01.10.in-addr.arpa",
        "256.10.in-addr.arpa",
        "1.2.3.4.5.in-addr.arpa",
        "Upper.ipa",
    ] {
        let p = mk(vec![DnsDelegationSpec {
            zone: bad_zone.to_owned(),
            devices: vec!["mac-arm".to_owned()],
            port: 53,
        }]);
        assert!(p.validate().is_err(), "{bad_zone:?} should be rejected");
    }
}

#[test]
fn bundle_store_detects_same_serial_equivocation_and_counts_it() {
    let dir = tempfile::tempdir().unwrap();
    let admin = SecretKey::generate();
    let id_a = SecretKey::generate().public();
    let id_b = SecretKey::generate().public();

    let p1 = sample_payload(2, id_a, id_b);
    let mut p2 = sample_payload(2, id_a, id_b);
    p2.network_name = "different-mesh".to_owned();
    let s1 = SignedBundle::sign(&p1, &admin).unwrap();
    let s2 = SignedBundle::sign(&p2, &admin).unwrap();
    assert_ne!(s1.signature(), s2.signature());

    let bundle_path = dir.path().join("bundle.signed");
    fs::write(&bundle_path, s1.raw_bytes()).unwrap();
    let store = BundleStore::load(admin.public(), bundle_path, None).unwrap();
    assert_eq!(store.equivocation_count(), 0);

    // Same bytes -> AlreadyCurrent, not equivocation.
    assert!(matches!(
        store.apply_network_bundle(s1.raw_bytes()).unwrap(),
        ApplyOutcome::AlreadyCurrent { serial: 2 }
    ));
    assert_eq!(store.equivocation_count(), 0);

    // Different valid admin signature at same serial -> RejectedEquivocation.
    assert!(matches!(
        store.apply_network_bundle(s2.raw_bytes()).unwrap(),
        ApplyOutcome::RejectedEquivocation { serial: 2 }
    ));
    assert_eq!(store.equivocation_count(), 1);
}
