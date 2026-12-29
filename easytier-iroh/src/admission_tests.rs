use std::{net::SocketAddr, sync::Arc, time::Duration};

use iroh::{Endpoint, RelayMode, SecretKey, endpoint::presets};

use super::*;
use crate::PEER_ALPN;

#[tokio::test]
async fn empty_allowlist_denies_by_default() {
    let allowlist = PeerAllowlist::default();
    let peer = SecretKey::generate().public();
    assert!(!allowlist.is_allowed(&peer));

    let addr = EndpointAddr::new(peer);
    assert!(matches!(
        allowlist.before_connect(&addr, PEER_ALPN).await,
        BeforeConnectOutcome::Reject
    ));
}

#[tokio::test]
async fn replace_updates_allowlist_for_shared_clones() {
    let peer_a = SecretKey::generate().public();
    let peer_b = SecretKey::generate().public();
    let allowlist = PeerAllowlist::new([peer_a]);
    let shared = allowlist.clone();

    assert!(shared.is_allowed(&peer_a));
    assert!(!shared.is_allowed(&peer_b));

    allowlist.replace([peer_b]);
    assert!(!shared.is_allowed(&peer_a));
    assert!(shared.is_allowed(&peer_b));
}

async fn loopback_endpoint(hooks: Option<PeerAllowlist>) -> Endpoint {
    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .alpns(vec![PEER_ALPN.to_vec()]);
    if let Some(hooks) = hooks {
        builder = builder.hooks(hooks);
    }
    builder.bind().await.unwrap()
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let sock = ep.addr().ip_addrs().next().copied().unwrap();
    EndpointAddr::new(ep.id()).with_ip_addr(sock)
}

#[tokio::test]
async fn after_handshake_accepts_listed_and_rejects_unlisted_peers() {
    let allowed_client = loopback_endpoint(None).await;
    let denied_client = loopback_endpoint(None).await;
    let allowlist = PeerAllowlist::new([allowed_client.id()]);
    let server = loopback_endpoint(Some(allowlist)).await;
    let server_addr = loopback_addr(&server);

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                let incoming = server.accept().await?;
                if let Ok(conn) = incoming.await {
                    return Some(conn);
                }
            }
        }
    });

    let denied_result = tokio::time::timeout(
        Duration::from_secs(5),
        denied_client.connect(server_addr.clone(), PEER_ALPN),
    )
    .await
    .expect("denied connect timed out");
    if let Ok(conn) = denied_result {
        let close_err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("rejected connection never closed");
        assert!(
            matches!(
                close_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
                    if frame.error_code == CODE_PEER_NOT_ALLOWED
            ),
            "unexpected close error for unlisted peer: {close_err:?}"
        );
    }

    let ok_conn = tokio::time::timeout(
        Duration::from_secs(5),
        allowed_client.connect(server_addr, PEER_ALPN),
    )
    .await
    .expect("allowed connect timed out")
    .expect("allowed client should connect");

    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .expect("server accept timed out")
        .unwrap()
        .expect("server should yield allowed connection");
    assert_eq!(server_conn.remote_id(), allowed_client.id());
    assert_eq!(ok_conn.remote_id(), server.id());
    assert!(is_pq_hybrid_handshake(&ok_conn));
    assert!(is_pq_hybrid_handshake(&server_conn));

    server.close().await;
    allowed_client.close().await;
    denied_client.close().await;
}

#[tokio::test]
async fn provisional_bundle_alpn_admits_unlisted_only_on_bundle_alpn() {
    let allowlist = PeerAllowlist::default();
    allowlist.set_allow_provisional_bundle(true);

    let unlisted = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();

    assert!(matches!(
        allowlist
            .before_connect(&EndpointAddr::new(unlisted.id()), BUNDLE_ALPN)
            .await,
        BeforeConnectOutcome::Reject
    ));

    let server = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![PEER_ALPN.to_vec(), BUNDLE_ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .hooks(allowlist)
        .bind()
        .await
        .unwrap();
    let server_addr = EndpointAddr::new(server.id())
        .with_ip_addr(server.bound_sockets().into_iter().next().unwrap());

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                let incoming = server.accept().await?;
                if let Ok(conn) = incoming.await {
                    return Some(conn);
                }
            }
        }
    });

    let peer_res = tokio::time::timeout(
        Duration::from_secs(5),
        unlisted.connect(server_addr.clone(), PEER_ALPN),
    )
    .await
    .unwrap();
    if let Ok(conn) = peer_res {
        let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .unwrap();
        assert!(matches!(
            err,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
                if f.error_code == CODE_PEER_NOT_ALLOWED
        ));
    }

    let bundle_conn = tokio::time::timeout(
        Duration::from_secs(5),
        unlisted.connect(server_addr, BUNDLE_ALPN),
    )
    .await
    .unwrap()
    .expect("provisional BUNDLE_ALPN connect should be admitted");
    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .unwrap()
        .unwrap()
        .expect("server should yield provisional bundle connection");
    assert_eq!(server_conn.alpn(), BUNDLE_ALPN);
    assert_eq!(server_conn.remote_id(), unlisted.id());
    drop(bundle_conn);

    server.close().await;
    unlisted.close().await;
}

#[tokio::test]
async fn peer_allowed_gates_peer_alpn_while_keeping_bundle_gossip_open() {
    let isolated_member = loopback_endpoint(None).await;
    let policy_peer = loopback_endpoint(None).await;

    let allowlist = PeerAllowlist::new([isolated_member.id(), policy_peer.id()]);
    allowlist.set_peer_allowed([policy_peer.id()]);

    assert!(allowlist.is_allowed(&isolated_member.id()));
    assert!(!allowlist.is_peer_allowed(&isolated_member.id()));
    assert!(matches!(
        allowlist
            .before_connect(&EndpointAddr::new(isolated_member.id()), PEER_ALPN)
            .await,
        BeforeConnectOutcome::Reject
    ));
    assert!(matches!(
        allowlist
            .before_connect(&EndpointAddr::new(isolated_member.id()), BUNDLE_ALPN)
            .await,
        BeforeConnectOutcome::Accept
    ));

    let server = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![PEER_ALPN.to_vec(), BUNDLE_ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .hooks(allowlist)
        .bind()
        .await
        .unwrap();
    let server_addr = loopback_addr(&server);

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move {
            loop {
                let incoming = server.accept().await?;
                if let Ok(conn) = incoming.await {
                    return Some(conn);
                }
            }
        }
    });

    // Policy-isolated member must be rejected on PEER_ALPN at QUIC handshake.
    let denied = tokio::time::timeout(
        Duration::from_secs(5),
        isolated_member.connect(server_addr.clone(), PEER_ALPN),
    )
    .await
    .unwrap();
    if let Ok(conn) = denied {
        let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .unwrap();
        assert!(matches!(
            err,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
                if f.error_code == CODE_PEER_NOT_ALLOWED
        ));
    }

    // Same isolated member MUST still connect on BUNDLE_ALPN for bundle gossip.
    let gossip_conn = tokio::time::timeout(
        Duration::from_secs(5),
        isolated_member.connect(server_addr, BUNDLE_ALPN),
    )
    .await
    .unwrap()
    .expect("isolated member must remain allowed on BUNDLE_ALPN");
    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .unwrap()
        .unwrap()
        .expect("server must accept isolated member on BUNDLE_ALPN");
    assert_eq!(server_conn.alpn(), BUNDLE_ALPN);
    drop(gossip_conn);

    server.close().await;
    isolated_member.close().await;
    policy_peer.close().await;
}

#[tokio::test]
async fn after_handshake_rejects_classical_only_kex_with_code_pq_required() {
    let mut classical_provider = rustls::crypto::ring::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let classical_client = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .crypto_provider(Arc::new(classical_provider))
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap();

    let allowlist = PeerAllowlist::new([classical_client.id()]);
    let server = loopback_endpoint(Some(allowlist)).await;
    let server_addr = loopback_addr(&server);

    let accept_task = tokio::spawn({
        let server = server.clone();
        async move {
            let incoming = server.accept().await?;
            incoming.await.ok()
        }
    });

    let res = tokio::time::timeout(
        Duration::from_secs(5),
        classical_client.connect(server_addr, PEER_ALPN),
    )
    .await
    .expect("classical connect timed out");
    if let Ok(conn) = res {
        let err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("classical connection never closed");
        assert!(
            matches!(
                err,
                iroh::endpoint::ConnectionError::ApplicationClosed(ref f)
                    if f.error_code == CODE_PQ_REQUIRED
            ),
            "expected CODE_PQ_REQUIRED for classical X25519 peer, got {err:?}"
        );
    }
    let server_conn = tokio::time::timeout(Duration::from_secs(5), accept_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        server_conn.is_none(),
        "server must not yield a classical-only QUIC connection"
    );

    server.close().await;
    classical_client.close().await;
}
