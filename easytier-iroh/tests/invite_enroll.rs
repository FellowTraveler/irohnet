//! End-to-end QUIC enrollment integration tests for `irohnet invite` / `irohnet join`.

use std::{net::Ipv4Addr, time::Duration};

use easytier_iroh::{
    bundle::{BundleDevice, BundlePayload, PolicySpec, SignedBundle},
    invite::{
        ApprovalDecision, InviteServer, InviteServerConfig, InviteToken, join_with_invite,
        join_with_invite_psk, next_available_ipv4,
    },
};
use iroh::SecretKey;

fn base_bundle() -> BundlePayload {
    BundlePayload {
        version: 1,
        serial: 1,
        network_name: "irohnet-test".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec![],
        devices: vec![BundleDevice {
            name: "admin-mac".to_owned(),
            endpoint_id: SecretKey::generate().public(),
            ipv4: Ipv4Addr::new(10, 77, 0, 1),
            tags: vec!["workstations".to_owned()],
            direct_addrs: vec![],
            advertise_routes: vec![],
            exit_node: false,
        }],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_and_join_enrolls_device_and_verifies_signed_bundle() {
    let admin_key = SecretKey::generate();
    let joiner_key = SecretKey::generate();
    let expected_joiner_id = joiner_key.public();

    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.public(),
        network_name: "irohnet-test".to_owned(),
        suggested_name: Some("macbook-air".to_owned()),
        relay_urls: vec![],
        relay_auth_token: None,
        psk: None,
        direct_addrs: vec![],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ttl: Duration::from_secs(30),
    })
    .await
    .unwrap();

    let uri = server.invite().encode_uri().unwrap();
    let decoded = InviteToken::decode_uri(&uri).unwrap();
    assert!(!decoded.direct_addrs.is_empty());

    let admin_key_clone = admin_key.clone();
    let server_task = tokio::spawn(async move {
        let mut payload = base_bundle();
        server
            .accept_one(move |pending| {
                assert_eq!(pending.endpoint_id, expected_joiner_id);
                assert_eq!(pending.requested_hostname, "macbook-air");
                let ip = next_available_ipv4(&payload)?;
                payload.serial += 1;
                payload.devices.push(BundleDevice {
                    name: pending.requested_hostname.clone(),
                    endpoint_id: pending.endpoint_id,
                    ipv4: ip,
                    tags: vec!["workstations".to_owned()],
                    direct_addrs: vec![],
                    advertise_routes: vec![],
                    exit_node: false,
                });
                let signed = SignedBundle::sign(&payload, &admin_key_clone)?;
                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(signed),
                    assigned_name: pending.requested_hostname.clone(),
                    assigned_ipv4: ip,
                    dns_tld: "mesh".to_owned(),
                })
            })
            .await
    });

    let outcome = join_with_invite(&decoded, joiner_key, "macbook-air")
        .await
        .unwrap();
    let enrolled = server_task.await.unwrap().unwrap();

    assert_eq!(enrolled.endpoint_id, expected_joiner_id);
    assert_eq!(enrolled.name, "macbook-air");
    assert_eq!(enrolled.ipv4, Ipv4Addr::new(10, 77, 0, 2));
    assert_eq!(enrolled.serial, 2);

    assert_eq!(outcome.assigned_name, "macbook-air");
    assert_eq!(outcome.assigned_ipv4, Ipv4Addr::new(10, 77, 0, 2));
    assert_eq!(outcome.dns_tld, "mesh");
    assert_eq!(outcome.signed_bundle.serial(), 2);
    assert!(
        outcome
            .signed_bundle
            .payload()
            .device_by_id(&expected_joiner_id)
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_rejects_wrong_token_then_accepts_valid_joiner() {
    let admin_key = SecretKey::generate();
    let attacker_key = SecretKey::generate();
    let legit_key = SecretKey::generate();
    let legit_id = legit_key.public();

    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.public(),
        network_name: "irohnet-test".to_owned(),
        suggested_name: None,
        relay_urls: vec![],
        relay_auth_token: None,
        psk: None,
        direct_addrs: vec![],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ttl: Duration::from_secs(30),
    })
    .await
    .unwrap();

    let real_invite = server.invite().clone();
    let mut bad_invite = real_invite.clone();
    bad_invite.secret[0] ^= 0xff;

    let admin_key_clone = admin_key.clone();
    let server_task = tokio::spawn(async move {
        let mut payload = base_bundle();
        server
            .accept_one(move |pending| {
                let ip = next_available_ipv4(&payload)?;
                payload.serial += 1;
                payload.devices.push(BundleDevice {
                    name: pending.requested_hostname.clone(),
                    endpoint_id: pending.endpoint_id,
                    ipv4: ip,
                    tags: vec![],
                    direct_addrs: vec![],
                    advertise_routes: vec![],
                    exit_node: false,
                });
                let signed = SignedBundle::sign(&payload, &admin_key_clone)?;
                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(signed),
                    assigned_name: pending.requested_hostname.clone(),
                    assigned_ipv4: ip,
                    dns_tld: "mesh".to_owned(),
                })
            })
            .await
    });

    // Wrong token must be rejected without consuming the invite.
    let err = join_with_invite(&bad_invite, attacker_key, "attacker")
        .await
        .expect_err("wrong token must be rejected");
    assert!(
        err.to_string().contains("invalid invite token"),
        "unexpected error: {err:#}"
    );

    // Legitimate joiner with the real token still succeeds.
    let outcome = join_with_invite(&real_invite, legit_key, "legit-laptop")
        .await
        .unwrap();
    let enrolled = server_task.await.unwrap().unwrap();
    assert_eq!(enrolled.endpoint_id, legit_id);
    assert_eq!(outcome.assigned_name, "legit-laptop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_rejects_expired_invite_and_wrong_admin_signature() {
    let admin_key = SecretKey::generate();
    let rogue_admin_key = SecretKey::generate();
    let joiner_key = SecretKey::generate();

    // 1. Expired invite fails immediately before dialing.
    let expired = InviteToken {
        inviter: SecretKey::generate().public(),
        admin_pubkey: admin_key.public(),
        secret: [7u8; 16],
        expires_at: 1,
        relay_urls: vec![],
        direct_addrs: vec!["127.0.0.1:1".parse().unwrap()],
        network_name: "irohnet-test".to_owned(),
        suggested_name: None,
        relay_auth_token: None,
    };
    let err = join_with_invite(&expired, joiner_key.clone(), "late-mac")
        .await
        .expect_err("expired invite must be rejected");
    assert!(err.to_string().contains("expired"), "unexpected: {err:#}");

    // 2. Bundle signed by a key that doesn't match invite.admin_pubkey must be rejected.
    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.public(),
        network_name: "irohnet-test".to_owned(),
        suggested_name: None,
        relay_urls: vec![],
        relay_auth_token: None,
        psk: None,
        direct_addrs: vec![],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ttl: Duration::from_secs(30),
    })
    .await
    .unwrap();
    let invite = server.invite().clone();

    let server_task = tokio::spawn(async move {
        let mut payload = base_bundle();
        server
            .accept_one(move |pending| {
                let ip = next_available_ipv4(&payload)?;
                payload.serial += 1;
                payload.devices.push(BundleDevice {
                    name: pending.requested_hostname.clone(),
                    endpoint_id: pending.endpoint_id,
                    ipv4: ip,
                    tags: vec![],
                    direct_addrs: vec![],
                    advertise_routes: vec![],
                    exit_node: false,
                });
                // Sign with rogue key instead of admin_key!
                let signed = SignedBundle::sign(&payload, &rogue_admin_key)?;
                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(signed),
                    assigned_name: pending.requested_hostname.clone(),
                    assigned_ipv4: ip,
                    dns_tld: "mesh".to_owned(),
                })
            })
            .await
    });

    let err = join_with_invite(&invite, joiner_key, "victim-mac")
        .await
        .expect_err("bundle signed by wrong admin key must be rejected");
    assert!(
        err.to_string().contains("signature verification"),
        "unexpected error: {err:#}"
    );
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psk_auto_approve_and_batch_invite_enroll_multiple_servers() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let admin_key = SecretKey::generate();
    let psk = "oob-batch-secret-98765";

    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.public(),
        network_name: "corp".to_owned(),
        suggested_name: None,
        relay_urls: vec![],
        relay_auth_token: None,
        psk: Some(psk.to_owned()),
        direct_addrs: vec![],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ttl: Duration::from_secs(60),
    })
    .await
    .unwrap();

    // PSK must NEVER appear in the encoded URI or QR payload.
    let uri = server.invite().encode_uri().unwrap();
    assert!(!uri.contains(psk));
    let decoded = InviteToken::decode_uri(&uri).unwrap();

    let committed = Arc::new(AtomicUsize::new(0));
    let committed_cb = committed.clone();
    let admin_key_clone = admin_key.clone();
    let server_task = tokio::spawn(async move {
        let payload = Arc::new(std::sync::Mutex::new(base_bundle()));
        server
            .accept_many_async(
                Some(3),
                move |pending| {
                    let payload = payload.clone();
                    let admin_key_clone = admin_key_clone.clone();
                    async move {
                        assert!(pending.psk_matched, "PSK must match for approved joiners");
                        let mut guard = payload.lock().unwrap();
                        let ip = next_available_ipv4(&guard)?;
                        guard.serial += 1;
                        guard.devices.push(BundleDevice {
                            name: pending.requested_hostname.clone(),
                            endpoint_id: pending.endpoint_id,
                            ipv4: ip,
                            tags: vec!["servers".to_owned()],
                            direct_addrs: vec![],
                            advertise_routes: vec![],
                            exit_node: false,
                        });
                        let signed = SignedBundle::sign(&guard, &admin_key_clone)?;
                        Ok(ApprovalDecision::Approve {
                            signed_bundle: Box::new(signed),
                            assigned_name: pending.requested_hostname,
                            assigned_ipv4: ip,
                            dns_tld: "corp".to_owned(),
                        })
                    }
                },
                move |_| {
                    let committed_cb = committed_cb.clone();
                    async move {
                        committed_cb.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                },
            )
            .await
    });

    // Missing PSK and wrong PSK must both be rejected without consuming batch slots.
    let err_missing = join_with_invite(&decoded, SecretKey::generate(), "rogue-1")
        .await
        .expect_err("missing PSK must be rejected");
    assert!(err_missing.to_string().contains("PSK"), "{err_missing:#}");

    let err_wrong = join_with_invite_psk(&decoded, SecretKey::generate(), "rogue-2", Some("wrong"))
        .await
        .expect_err("wrong PSK must be rejected");
    assert!(err_wrong.to_string().contains("PSK"), "{err_wrong:#}");

    // Enroll 3 servers cleanly in a batch using the same invite URI + out-of-band PSK.
    for (idx, name) in ["web1.us-east", "web2.us-east", "web3.us-east"]
        .into_iter()
        .enumerate()
    {
        let out = join_with_invite_psk(&decoded, SecretKey::generate(), name, Some(psk))
            .await
            .unwrap();
        assert_eq!(out.assigned_name, name);
        assert_eq!(out.assigned_ipv4, Ipv4Addr::new(10, 77, 0, (idx + 2) as u8));
        assert_eq!(out.signed_bundle.serial(), (idx + 2) as u64);
        assert_eq!(out.dns_tld, "corp");
    }

    let enrolled = server_task.await.unwrap().unwrap();
    assert_eq!(enrolled.len(), 3);
    assert_eq!(committed.load(Ordering::SeqCst), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_token_probes_do_not_abort_batch_and_committed_peer_redelivers_verbatim() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let admin_key = SecretKey::generate();
    let psk = "batch-redeliver-secret-1234";
    let server = InviteServer::bind(InviteServerConfig {
        admin_pubkey: admin_key.public(),
        network_name: "corp".to_owned(),
        suggested_name: None,
        relay_urls: vec![],
        relay_auth_token: None,
        psk: Some(psk.to_owned()),
        direct_addrs: vec![],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        ttl: Duration::from_secs(60),
    })
    .await
    .unwrap();
    let invite = server.invite().clone();
    let mut bad_token_invite = invite.clone();
    bad_token_invite.secret = [0xAA; 16];

    let approve_calls = Arc::new(AtomicUsize::new(0));
    let approve_calls_cb = approve_calls.clone();
    let admin_cb = admin_key.clone();
    let server_task = tokio::spawn(async move {
        let payload = Arc::new(std::sync::Mutex::new(base_bundle()));
        server
            .accept_many_async(
                Some(2),
                move |pending| {
                    let payload = payload.clone();
                    let admin_cb = admin_cb.clone();
                    let approve_calls_cb = approve_calls_cb.clone();
                    async move {
                        approve_calls_cb.fetch_add(1, Ordering::SeqCst);
                        let mut guard = payload.lock().unwrap();
                        let ip = next_available_ipv4(&guard)?;
                        guard.serial += 1;
                        guard.devices.push(BundleDevice {
                            name: pending.requested_hostname.clone(),
                            endpoint_id: pending.endpoint_id,
                            ipv4: ip,
                            tags: vec![],
                            direct_addrs: vec![],
                            advertise_routes: vec![],
                            exit_node: false,
                        });
                        let signed = SignedBundle::sign(&guard, &admin_cb)?;
                        Ok(ApprovalDecision::Approve {
                            signed_bundle: Box::new(signed),
                            assigned_name: pending.requested_hostname,
                            assigned_ipv4: ip,
                            dns_tld: "corp".to_owned(),
                        })
                    }
                },
                |_| async { Ok(()) },
            )
            .await
    });

    // 6 bad-token probes from distinct attackers must NOT abort the batch invite.
    for idx in 0..6 {
        let err = join_with_invite_psk(
            &bad_token_invite,
            SecretKey::generate(),
            &format!("probe-{idx}"),
            Some(psk),
        )
        .await
        .expect_err("bad token must fail");
        assert!(err.to_string().contains("invalid invite token"), "{err:#}");
    }

    // First legitimate device joins, then reconnects: must get verbatim re-delivery without
    // re-invoking approve_fn or consuming the 2nd max_uses slot.
    let dev1 = SecretKey::generate();
    let first = join_with_invite_psk(&invite, dev1.clone(), "node-one", Some(psk))
        .await
        .unwrap();
    let redelivered = join_with_invite_psk(&invite, dev1, "node-one", Some(psk))
        .await
        .unwrap();
    assert_eq!(
        first.signed_bundle.raw_bytes(),
        redelivered.signed_bundle.raw_bytes()
    );
    assert_eq!(approve_calls.load(Ordering::SeqCst), 1);

    // Second slot is still available and completes the batch.
    let dev2 = SecretKey::generate();
    let second = join_with_invite_psk(&invite, dev2, "node-two", Some(psk))
        .await
        .unwrap();
    assert_eq!(second.assigned_name, "node-two");

    let enrolled = server_task.await.unwrap().unwrap();
    assert_eq!(enrolled.len(), 2);
    assert_eq!(approve_calls.load(Ordering::SeqCst), 2);
}
