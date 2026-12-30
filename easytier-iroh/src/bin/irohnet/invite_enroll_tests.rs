use easytier_iroh::{
    bundle::{BUNDLE_FORMAT_VERSION, PolicySpec},
    key_store::load_or_create_and_lock,
};
use iroh::SecretKey;

use super::*;

#[tokio::test]
async fn concurrent_enrollments_serialize_serials_and_ips_with_file_lock() {
    let dir = tempfile::tempdir().unwrap();
    let admin_key_path = dir.path().join("admin.key");
    let admin = load_or_create_and_lock(&admin_key_path).unwrap();
    let admin_pub = admin.endpoint_id();
    drop(admin);

    let existing_id = SecretKey::generate().public();
    let initial = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![BundleDevice {
            name: "seed".to_owned(),
            endpoint_id: existing_id,
            ipv4: "10.77.0.1".parse().unwrap(),
            tags: Vec::new(),
            direct_addrs: Vec::new(),
            advertise_routes: Vec::new(),
            exit_node: false,
        }],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let bundle_path = dir.path().join("bundle.toml");
    let bundle_out = dir.path().join("bundle.signed");
    std::fs::write(&bundle_path, toml::to_string_pretty(&initial).unwrap()).unwrap();

    let mk_ctx = |tag: &str| EnrollContext {
        admin_key_path: admin_key_path.clone(),
        admin_pubkey: admin_pub,
        unlocked_admin_seed: None,
        bundle_path: bundle_path.clone(),
        bundle_out_path: bundle_out.clone(),
        push_bundle: None,
        source_kind: BundleSourceKind::UnsignedToml,
        in_place_signed: false,
        auto_approve: true,
        fixed_name: None,
        fixed_ip: None,
        tags: vec![tag.to_owned()],
        dns_tld: "mesh".to_owned(),
        pending_toml: Arc::new(Mutex::new(None)),
        latest_payload: Arc::new(Mutex::new(initial.clone())),
        active_lock: Arc::new(Mutex::new(None)),
    };

    let ctx1 = mk_ctx("ssh");
    let ctx2 = mk_ctx("windows");
    let id1 = SecretKey::generate().public();
    let id2 = SecretKey::generate().public();

    let t1 = tokio::spawn(async move {
        let dec = approve_joiner(
            &ctx1,
            PendingJoin {
                endpoint_id: id1,
                requested_hostname: "laptop".to_owned(),
                psk_matched: true,
            },
        )
        .await
        .unwrap();
        // Simulate QUIC delivery latency while holding the exclusive file lock.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        let ApprovalDecision::Approve {
            signed_bundle,
            assigned_name,
            assigned_ipv4,
            ..
        } = dec
        else {
            panic!("expected approve");
        };
        let serial = signed_bundle.serial();
        commit_enrolled_device(
            &ctx1,
            &EnrolledDevice {
                endpoint_id: id1,
                name: assigned_name,
                ipv4: assigned_ipv4,
                serial,
                signed_bundle: *signed_bundle,
            },
        )
        .unwrap();
        (serial, assigned_ipv4)
    });

    let t2 = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let dec = approve_joiner(
            &ctx2,
            PendingJoin {
                endpoint_id: id2,
                requested_hostname: "winbox".to_owned(),
                psk_matched: true,
            },
        )
        .await
        .unwrap();
        let ApprovalDecision::Approve {
            signed_bundle,
            assigned_name,
            assigned_ipv4,
            ..
        } = dec
        else {
            panic!("expected approve");
        };
        let serial = signed_bundle.serial();
        commit_enrolled_device(
            &ctx2,
            &EnrolledDevice {
                endpoint_id: id2,
                name: assigned_name,
                ipv4: assigned_ipv4,
                serial,
                signed_bundle: *signed_bundle,
            },
        )
        .unwrap();
        (serial, assigned_ipv4)
    });

    let (r1, r2) = tokio::join!(t1, t2);
    let (s1, ip1) = r1.unwrap();
    let (s2, ip2) = r2.unwrap();
    assert_ne!(s1, s2, "parallel enrollments must never reuse a serial");
    assert_ne!(
        ip1, ip2,
        "parallel enrollments must never assign the same IP"
    );
    assert_eq!(s1.min(s2), 2);
    assert_eq!(s1.max(s2), 3);

    let (_, final_payload) = load_bundle_source(&bundle_path, admin_pub).unwrap();
    assert_eq!(final_payload.serial, 3);
    assert_eq!(final_payload.devices.len(), 3);
    assert!(final_payload.device_by_id(&id1).is_some());
    assert!(final_payload.device_by_id(&id2).is_some());
}

#[tokio::test]
async fn invite_rejects_joiner_hostname_inside_delegated_dns_zone() {
    use easytier_iroh::bundle::{DnsConfig, DnsDelegationSpec};

    let dir = tempfile::tempdir().unwrap();
    let admin_key_path = dir.path().join("admin.key");
    let admin = load_or_create_and_lock(&admin_key_path).unwrap();
    let admin_pub = admin.endpoint_id();
    drop(admin);

    let seed_id = SecretKey::generate().public();
    let initial = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 1,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![BundleDevice {
            name: "ipa1.austin".to_owned(),
            endpoint_id: seed_id,
            ipv4: "10.77.0.1".parse().unwrap(),
            tags: Vec::new(),
            direct_addrs: Vec::new(),
            advertise_routes: Vec::new(),
            exit_node: false,
        }],
        policy: PolicySpec::default(),
        dns: DnsConfig {
            delegations: vec![DnsDelegationSpec {
                zone: "ipa".to_owned(),
                devices: vec!["ipa1.austin".to_owned()],
                port: 53,
            }],
        },
        expires_at: None,
    };
    let bundle_path = dir.path().join("bundle.toml");
    let bundle_out = dir.path().join("bundle.signed");
    std::fs::write(&bundle_path, toml::to_string_pretty(&initial).unwrap()).unwrap();

    let ctx = EnrollContext {
        admin_key_path,
        admin_pubkey: admin_pub,
        unlocked_admin_seed: None,
        bundle_path,
        bundle_out_path: bundle_out,
        push_bundle: None,
        source_kind: BundleSourceKind::UnsignedToml,
        in_place_signed: false,
        auto_approve: true,
        fixed_name: None,
        fixed_ip: None,
        tags: Vec::new(),
        dns_tld: "mesh".to_owned(),
        pending_toml: Arc::new(Mutex::new(None)),
        latest_payload: Arc::new(Mutex::new(initial)),
        active_lock: Arc::new(Mutex::new(None)),
    };

    for blocked in ["ipa", "client1.ipa", "sub.client1.ipa"] {
        let dec = approve_joiner(
            &ctx,
            PendingJoin {
                endpoint_id: SecretKey::generate().public(),
                requested_hostname: blocked.to_owned(),
                psk_matched: true,
            },
        )
        .await
        .unwrap();
        release_enroll_lock(&ctx);
        match dec {
            ApprovalDecision::Reject { reason } => {
                assert!(
                    reason.contains("delegated DNS zone"),
                    "expected delegated-zone rejection for {blocked}, got: {reason}"
                );
            }
            ApprovalDecision::Approve { .. } => {
                panic!("hostname {blocked} inside delegated zone must be rejected");
            }
        }
    }

    // Device outside the delegated zone enrolls cleanly.
    let ok = approve_joiner(
        &ctx,
        PendingJoin {
            endpoint_id: SecretKey::generate().public(),
            requested_hostname: "workstation.austin".to_owned(),
            psk_matched: true,
        },
    )
    .await
    .unwrap();
    release_enroll_lock(&ctx);
    assert!(matches!(ok, ApprovalDecision::Approve { .. }));
}

#[tokio::test]
async fn invite_and_bundle_sign_share_admin_high_water_serial_and_reject_u64_max() {
    use crate::bundle_cli::{BundleCommand, run_bundle_command};

    let dir = tempfile::tempdir().unwrap();
    let admin_key_path = dir.path().join("admin.key");
    let admin = load_or_create_and_lock(&admin_key_path).unwrap();
    let admin_pub = admin.endpoint_id();
    drop(admin);

    let initial = BundlePayload {
        version: BUNDLE_FORMAT_VERSION,
        serial: 5,
        network_name: "mesh".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: Vec::new(),
        devices: vec![BundleDevice {
            name: "seed".to_owned(),
            endpoint_id: SecretKey::generate().public(),
            ipv4: "10.77.0.1".parse().unwrap(),
            tags: Vec::new(),
            direct_addrs: Vec::new(),
            advertise_routes: Vec::new(),
            exit_node: false,
        }],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let bundle_toml = dir.path().join("bundle.toml");
    let bundle_out = dir.path().join("bundle.signed");
    std::fs::write(&bundle_toml, toml::to_string_pretty(&initial).unwrap()).unwrap();

    run_bundle_command(BundleCommand::Sign {
        admin_key: admin_key_path.clone(),
        passphrase_file: None,
        input: bundle_toml.clone(),
        out: bundle_out.clone(),
    })
    .unwrap();

    // Re-signing at the same serial 5 with the same admin key must be refused.
    let dup = run_bundle_command(BundleCommand::Sign {
        admin_key: admin_key_path.clone(),
        passphrase_file: None,
        input: bundle_toml.clone(),
        out: bundle_out.clone(),
    });
    assert!(dup.is_err(), "same-serial bundle sign must be rejected");

    // Serial u64::MAX must fail closed instead of saturating and equivocating.
    let mut max_payload = initial;
    max_payload.serial = u64::MAX;
    std::fs::write(&bundle_toml, toml::to_string_pretty(&max_payload).unwrap()).unwrap();
    let ctx = EnrollContext {
        admin_key_path,
        admin_pubkey: admin_pub,
        unlocked_admin_seed: None,
        bundle_path: bundle_toml,
        bundle_out_path: bundle_out,
        push_bundle: None,
        source_kind: BundleSourceKind::UnsignedToml,
        in_place_signed: false,
        auto_approve: true,
        fixed_name: None,
        fixed_ip: None,
        tags: Vec::new(),
        dns_tld: "mesh".to_owned(),
        pending_toml: Arc::new(Mutex::new(None)),
        latest_payload: Arc::new(Mutex::new(max_payload)),
        active_lock: Arc::new(Mutex::new(None)),
    };
    let overflow = approve_joiner(
        &ctx,
        PendingJoin {
            endpoint_id: SecretKey::generate().public(),
            requested_hostname: "overflow-node".to_owned(),
            psk_matched: true,
        },
    )
    .await;
    release_enroll_lock(&ctx);
    assert!(overflow.is_err(), "u64::MAX serial increment must error");
}
