//! Invite enrollment application-ACK and close-before-stream regression tests.

use std::{net::Ipv4Addr, time::Duration};

use easytier_iroh::{
    ENROLL_ALPN,
    invite::{
        ApprovalDecision, InviteServer, InviteServerConfig, compute_psk_proof, join_with_invite_psk,
    },
};
use iroh::{EndpointAddr, SecretKey, endpoint::VarInt};

use crate::helpers::{bind_client, sign_bundle};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_requires_application_ack_and_ignores_close_before_stream() {
    let admin_key = SecretKey::generate();
    let psk = "cross-project-lesson-psk";
    let make_server = || async {
        InviteServer::bind(InviteServerConfig {
            admin_pubkey: admin_key.public(),
            network_name: "iso-test".to_owned(),
            suggested_name: Some("joiner".to_owned()),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            psk: Some(psk.to_owned()),
            direct_addrs: Vec::new(),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ttl: Duration::from_secs(60),
        })
        .await
        .unwrap()
    };

    // 1. Peer closes before stream attaches, then a second peer reads Approved but closes
    // without CODE_ENROLL_OK -> inviter must NOT report enrollment success.
    let server = make_server().await;
    let invite = server.invite().clone();
    let inviter_addr = EndpointAddr::new(invite.inviter).with_ip_addr(invite.direct_addrs[0]);
    let admin_for_cb = admin_key.clone();
    let server_task = tokio::spawn(async move {
        server
            .accept_one(move |pending| {
                let b = sign_bundle(
                    &admin_for_cb,
                    5,
                    vec![(
                        "joiner".to_owned(),
                        pending.endpoint_id,
                        Ipv4Addr::new(10, 77, 0, 9),
                    )],
                );
                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(b),
                    assigned_name: "joiner".to_owned(),
                    assigned_ipv4: Ipv4Addr::new(10, 77, 0, 9),
                    dns_tld: "mesh".to_owned(),
                })
            })
            .await
    });

    let early_ep = bind_client(SecretKey::generate()).await;
    let early_conn = early_ep
        .connect(inviter_addr.clone(), ENROLL_ALPN)
        .await
        .unwrap();
    early_conn.close(VarInt::from_u32(1), b"closed-before-stream");
    early_ep.close().await;

    let bad_joiner_key = SecretKey::generate();
    let bad_ep = bind_client(bad_joiner_key.clone()).await;
    let bad_conn = bad_ep.connect(inviter_addr, ENROLL_ALPN).await.unwrap();
    let (mut send, mut recv) = bad_conn.open_bi().await.unwrap();
    let proof =
        compute_psk_proof(psk, invite.inviter, bad_joiner_key.public(), &invite.secret).unwrap();
    let proof_hex: String = proof.iter().map(|b| format!("{b:02x}")).collect();
    let token_hex: String = invite.secret.iter().map(|b| format!("{b:02x}")).collect();
    let req_bytes = serde_json::to_vec(&serde_json::json!({
        "token_hex": token_hex,
        "hostname": "joiner",
        "psk_proof_hex": proof_hex,
    }))
    .unwrap();
    send.write_all(&(req_bytes.len() as u32).to_be_bytes())
        .await
        .unwrap();
    send.write_all(&req_bytes).await.unwrap();
    send.finish().unwrap();
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await.unwrap();
    let mut resp_body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
    recv.read_exact(&mut resp_body).await.unwrap();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    assert_eq!(resp_json["status"], "approved", "got {resp_json}");
    assert!(
        resp_json["bundle_signed"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "approved response must carry signed bundle"
    );
    bad_conn.close(VarInt::from_u32(2), b"disk-write-failed");
    bad_ep.close().await;

    let err = server_task
        .await
        .unwrap()
        .expect_err("inviter must fail when joiner closes without CODE_ENROLL_OK ack");
    assert!(
        err.to_string().contains("rejected delivered bundle"),
        "unexpected error: {err:#}"
    );

    // 2. Clean join delivers exact final bundle and succeeds only with application ack.
    let server2 = make_server().await;
    let invite2 = server2.invite().clone();
    let joiner_key = SecretKey::generate();
    let expected_bundle = sign_bundle(
        &admin_key,
        6,
        vec![(
            "joiner".to_owned(),
            joiner_key.public(),
            Ipv4Addr::new(10, 77, 0, 10),
        )],
    );
    let expected_for_cb = expected_bundle.clone();
    let inviter_task = tokio::spawn(async move {
        server2
            .accept_one(move |_| {
                Ok(ApprovalDecision::Approve {
                    signed_bundle: Box::new(expected_for_cb.clone()),
                    assigned_name: "joiner".to_owned(),
                    assigned_ipv4: Ipv4Addr::new(10, 77, 0, 10),
                    dns_tld: "mesh".to_owned(),
                })
            })
            .await
            .unwrap()
    });
    let joined = join_with_invite_psk(&invite2, joiner_key, "joiner", Some(psk))
        .await
        .unwrap();
    let enrolled = inviter_task.await.unwrap();
    assert_eq!(
        joined.signed_bundle.raw_bytes(),
        expected_bundle.raw_bytes()
    );
    assert_eq!(
        enrolled.signed_bundle.raw_bytes(),
        expected_bundle.raw_bytes()
    );
    assert_eq!(enrolled.serial, 6);
}
