use std::net::Ipv4Addr;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::SecretKey;

use super::*;
use crate::bundle::{BundleDevice, BundlePayload, PolicySpec};

fn sample_payload() -> BundlePayload {
    BundlePayload {
        version: 1,
        serial: 3,
        network_name: "irohnet".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec!["https://use1-1.relay.n0.iroh.link.".parse().unwrap()],
        devices: vec![
            BundleDevice {
                name: "mac-arm".to_owned(),
                endpoint_id: SecretKey::generate().public(),
                ipv4: Ipv4Addr::new(10, 77, 0, 1),
                tags: vec!["workstations".to_owned()],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
            BundleDevice {
                name: "mac-intel".to_owned(),
                endpoint_id: SecretKey::generate().public(),
                ipv4: Ipv4Addr::new(10, 77, 0, 2),
                tags: vec!["workstations".to_owned()],
                direct_addrs: vec![],
                advertise_routes: vec![],
                exit_node: false,
            },
        ],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    }
}

#[test]
fn invite_uri_round_trips_relays_direct_addrs_and_wrapped_whitespace() {
    let token = InviteToken {
        inviter: SecretKey::generate().public(),
        admin_pubkey: SecretKey::generate().public(),
        secret: [0xAB; 16],
        expires_at: 1_900_000_000,
        relay_urls: vec!["https://use1-1.relay.n0.iroh.link.".parse().unwrap()],
        direct_addrs: vec![
            "192.168.87.41:41642".parse().unwrap(),
            "[::1]:41642".parse().unwrap(),
        ],
        network_name: "irohnet".to_owned(),
        suggested_name: Some("macbook-air".to_owned()),
        relay_auth_token: None,
    };

    let uri = token.encode_uri().unwrap();
    assert!(uri.starts_with(INVITE_URI_PREFIX));
    let decoded = InviteToken::decode_uri(&uri).unwrap();
    assert_eq!(decoded, token);

    // Line-wrapped URI pasted from chat/email must still decode cleanly.
    let wrapped = format!("  {}\n  {}\n", &uri[..40], &uri[40..]);
    assert_eq!(InviteToken::decode_uri(&wrapped).unwrap(), token);

    let qr_light = token.render_qr_terminal(false).unwrap();
    let qr_dark = token.render_qr_terminal(true).unwrap();
    assert!(qr_light.contains('█') || qr_light.contains('▀') || qr_light.contains('▄'));
    assert!(qr_dark.lines().count() >= 15);
}

#[test]
fn invite_decode_rejects_bad_prefix_and_trailing_bytes() {
    assert!(InviteToken::decode_uri("https://example.com/invite").is_err());
    assert!(InviteToken::decode_uri("irohnet://invite/").is_err());

    let token = InviteToken {
        inviter: SecretKey::generate().public(),
        admin_pubkey: SecretKey::generate().public(),
        secret: [1u8; 16],
        expires_at: 100,
        relay_urls: vec![],
        direct_addrs: vec![],
        network_name: "net".to_owned(),
        suggested_name: None,
        relay_auth_token: None,
    };
    let uri = token.encode_uri().unwrap();
    let mut raw = URL_SAFE_NO_PAD
        .decode(uri.strip_prefix(INVITE_URI_PREFIX).unwrap())
        .unwrap();
    raw.push(0xff);
    let tampered = format!("{INVITE_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    assert!(InviteToken::decode_uri(&tampered).is_err());
}

#[test]
fn next_available_ipv4_skips_used_and_handles_full_subnet() {
    let mut payload = sample_payload();
    assert_eq!(
        next_available_ipv4(&payload).unwrap(),
        Ipv4Addr::new(10, 77, 0, 3)
    );

    payload.subnet = "10.77.0.0/30".parse().unwrap();
    assert!(next_available_ipv4(&payload).is_err());
}

#[test]
fn sanitize_device_name_preserves_internal_dots_and_strips_local_suffixes() {
    assert_eq!(
        sanitize_device_name("Chris's MacBook-Air.local").unwrap(),
        "chris-s-macbook-air"
    );
    assert_eq!(sanitize_device_name("mac-mini.lan").unwrap(), "mac-mini");
    assert_eq!(
        sanitize_device_name("john.doe-mbp.local").unwrap(),
        "john.doe-mbp"
    );
    assert_eq!(
        sanitize_device_name("macos_build.austin").unwrap(),
        "macos-build.austin"
    );
    assert!(sanitize_device_name("...").is_err());
}

#[test]
fn validate_explicit_device_name_rejects_underscores_with_dotted_hint() {
    assert_eq!(
        validate_explicit_device_name("MacOS-Build.Austin").unwrap(),
        "macos-build.austin"
    );
    let err = validate_explicit_device_name("macos_build.austin").expect_err(
        "explicit --name with underscore must fail loudly instead of silently mangling",
    );
    let msg = format!("{err:#}");
    assert!(
        msg.contains("try --name \"macos-build.austin\""),
        "expected dotted suggestion in error, got: {msg}"
    );
}

#[test]
fn debug_redacts_invite_secret() {
    let token = InviteToken {
        inviter: SecretKey::generate().public(),
        admin_pubkey: SecretKey::generate().public(),
        secret: [0xDE; 16],
        expires_at: 100,
        relay_urls: vec![],
        direct_addrs: vec![],
        network_name: "irohnet".to_owned(),
        suggested_name: None,
        relay_auth_token: Some("super-secret-relay-token".to_owned()),
    };
    let dbg = format!("{token:?}");
    assert!(dbg.contains("secret: \"<redacted>\""));
    assert!(!dbg.contains("222, 222"));
    assert!(!dbg.contains("dededede"));
    assert!(!dbg.contains("super-secret-relay-token"));

    // v2 invite URI round-trips relay_auth_token cleanly.
    let uri = token.encode_uri().unwrap();
    let decoded = InviteToken::decode_uri(&uri).unwrap();
    assert_eq!(decoded, token);
}

#[test]
fn parse_timeout_secs_supports_units_and_enforces_minimum() {
    assert_eq!(parse_timeout_secs("10").unwrap(), 10);
    assert_eq!(parse_timeout_secs("600s").unwrap(), 600);
    assert_eq!(parse_timeout_secs("30m").unwrap(), 1800);
    assert_eq!(parse_timeout_secs("24h").unwrap(), 86_400);
    assert_eq!(parse_timeout_secs("2d").unwrap(), 172_800);
    assert!(parse_timeout_secs("9s").is_err());
    assert!(parse_timeout_secs("0").is_err());
    assert!(parse_timeout_secs("abc").is_err());
}

#[test]
fn psk_proof_is_bound_to_psk_endpoints_and_secret() {
    let inviter = SecretKey::generate().public();
    let joiner = SecretKey::generate().public();
    let other = SecretKey::generate().public();
    let secret = [0x42; 16];
    let proof = compute_psk_proof("fleet-secret-123", inviter, joiner, &secret).unwrap();
    let proof_hex = crate::hex::encode(&proof);

    assert!(verify_psk_proof(
        "fleet-secret-123",
        inviter,
        joiner,
        &secret,
        &proof_hex
    ));
    assert!(!verify_psk_proof(
        "wrong-secret",
        inviter,
        joiner,
        &secret,
        &proof_hex
    ));
    assert!(!verify_psk_proof(
        "fleet-secret-123",
        inviter,
        other,
        &secret,
        &proof_hex
    ));
    assert!(!verify_psk_proof(
        "fleet-secret-123",
        other,
        joiner,
        &secret,
        &proof_hex
    ));
    assert!(!verify_psk_proof(
        "fleet-secret-123",
        inviter,
        joiner,
        &[0x43; 16],
        &proof_hex
    ));
}

#[test]
fn node_config_defaults_dns_tld_to_bundle_network_name() {
    use crate::config::NodeConfig;

    let admin = SecretKey::generate();
    let dev = SecretKey::generate();
    let payload = BundlePayload {
        version: 1,
        serial: 1,
        network_name: "corp".to_owned(),
        subnet: "10.77.0.0/16".parse().unwrap(),
        relay_urls: vec![],
        devices: vec![BundleDevice {
            name: "server1".to_owned(),
            endpoint_id: dev.public(),
            ipv4: Ipv4Addr::new(10, 77, 0, 1),
            tags: vec![],
            direct_addrs: vec![],
            advertise_routes: vec![],
            exit_node: false,
        }],
        policy: PolicySpec::default(),
        dns: Default::default(),
        expires_at: None,
    };
    let signed = crate::bundle::SignedBundle::sign(&payload, &admin).unwrap();

    // Omitted dns_tld inherits network_name from bundle.signed.
    let toml_omitted = format!(
        "key_path = \"/tmp/device.key\"\nadmin_pubkey = \"{}\"\nbundle_path = \"/tmp/bundle.signed\"\n",
        admin.public()
    );
    let cfg = NodeConfig::from_toml_str(&toml_omitted).unwrap();
    let resolved = cfg.resolve_with_bundle(dev.public(), &signed).unwrap();
    assert_eq!(resolved.dns_tld, "corp");

    // Explicit dns_tld still overrides bundle network_name.
    let toml_explicit = format!("{toml_omitted}dns_tld = \"custom\"\n");
    let cfg_exp = NodeConfig::from_toml_str(&toml_explicit).unwrap();
    let resolved_exp = cfg_exp.resolve_with_bundle(dev.public(), &signed).unwrap();
    assert_eq!(resolved_exp.dns_tld, "custom");

    // Invalid network_name (e.g. contains space) falls back cleanly to "mesh".
    assert_eq!(cfg.effective_dns_tld(Some("my invalid net")), "mesh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliver_approved_bundle_fails_on_non_ok_close_or_connection_loss() {
    use std::net::SocketAddr;

    use iroh::{Endpoint, EndpointAddr, RelayMode, endpoint::presets};

    let admin_key = SecretKey::generate();
    let signed = crate::bundle::SignedBundle::sign(&sample_payload(), &admin_key).unwrap();
    let alpn = b"irohnet/invite-deliver-test/1";

    for simulate_local_loss in [false, true] {
        let server_ep = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .alpns(vec![alpn.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let client_ep = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let server_addr = EndpointAddr::new(server_ep.id())
            .with_ip_addr(server_ep.bound_sockets().into_iter().next().unwrap());

        let (client_conn, server_conn) = tokio::join!(
            async { client_ep.connect(server_addr, alpn).await.unwrap() },
            async { server_ep.accept().await.unwrap().await.unwrap() }
        );

        let server_conn_closer = server_conn.clone();
        let client_task = tokio::spawn(async move {
            let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
            send.write_all(b"x").await.unwrap();
            let _ = recv.read_to_end(128 * 1024).await;
            if simulate_local_loss {
                // Simulate non-ApplicationClosed connection loss before joiner sends CODE_ENROLL_OK.
                server_conn_closer.close(crate::invite::wire::CODE_ENROLL_ERROR.into(), b"lost");
            } else {
                client_conn.close(crate::invite::wire::CODE_ENROLL_ERROR.into(), b"aborted");
            }
        });

        let (mut send, mut recv) = server_conn.accept_bi().await.unwrap();
        let mut marker = [0u8; 1];
        recv.read_exact(&mut marker).await.unwrap();

        let err = crate::invite::wire::deliver_approved_bundle(
            &mut send,
            &server_conn,
            client_ep.id(),
            signed.clone(),
            "node-a".to_owned(),
            Ipv4Addr::new(10, 77, 0, 10),
            "mesh".to_owned(),
        )
        .await
        .expect_err("non-OK close or connection loss must not report enrollment success");
        let msg = format!("{err:#}");
        if simulate_local_loss {
            assert!(msg.contains("connection lost"), "unexpected error: {msg}");
        } else {
            assert!(msg.contains("rejected"), "unexpected error: {msg}");
        }

        client_task.await.unwrap();
        client_ep.close().await;
        server_ep.close().await;
    }
}
