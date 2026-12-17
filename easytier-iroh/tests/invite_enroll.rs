//! End-to-end QUIC enrollment integration tests for `irohnet invite` / `irohnet join`.

use std::{net::Ipv4Addr, time::Duration};

use easytier_iroh::{
    bundle::{BundleDevice, BundlePayload, PolicySpec, SignedBundle},
    invite::{
        ApprovalDecision, InviteServer, InviteServerConfig, InviteToken, join_with_invite,
        next_available_ipv4,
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
