//! Defensive regression tests for listener ALPN isolation, bundle-sync close/cancel
//! lifecycles, reverse traffic during close, and invite application acknowledgments.

mod helpers;
mod invite_ack;

use std::{net::Ipv4Addr, time::Duration};

use easytier::instance::external_transport::NativeAcceptedTransport;
use easytier_core::{
    listener::ExternalListenerRequest,
    packet::{PacketType, ZCPacket},
};
use easytier_iroh::{
    BUNDLE_ALPN, build_guarded_external_transport, endpoint::PeerHint, endpoint_url,
};
use futures::{SinkExt as _, StreamExt as _};
use iroh::{EndpointAddr, SecretKey, endpoint::ConnectionError};
use tokio_util::sync::CancellationToken;

use self::helpers::{
    CODE_SYNC_BUSY, CODE_SYNC_DONE, CODE_SYNC_FAILED, bind_client, read_bundle_uni, sign_bundle,
    start_node, write_bundle_uni,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_bundle_sync_peers_do_not_block_normal_mesh_tunnel_progress() {
    let admin_key = SecretKey::generate();
    let server_key = SecretKey::generate();
    let data_key = SecretKey::generate();
    let busy_key = SecretKey::generate();
    let stall_keys: Vec<SecretKey> = (0..16).map(|_| SecretKey::generate()).collect();

    let mut devices = vec![
        (
            "server".to_owned(),
            server_key.public(),
            Ipv4Addr::new(10, 77, 0, 1),
        ),
        (
            "data".to_owned(),
            data_key.public(),
            Ipv4Addr::new(10, 77, 0, 2),
        ),
        (
            "busy".to_owned(),
            busy_key.public(),
            Ipv4Addr::new(10, 77, 0, 3),
        ),
    ];
    for (idx, k) in stall_keys.iter().enumerate() {
        devices.push((
            format!("stall-{idx}"),
            k.public(),
            Ipv4Addr::new(10, 77, 1, (idx + 1) as u8),
        ));
    }
    let b1 = sign_bundle(&admin_key, 1, devices.clone());
    let b2 = sign_bundle(&admin_key, 2, devices);

    let server = start_node(server_key, &admin_key, &b1, vec![BUNDLE_ALPN.to_vec()]).await;
    let server_addr = EndpointAddr::new(server.iroh.id()).with_ip_addr(server.addr);
    let transport = build_guarded_external_transport(&server.iroh, server.runtime.clone());
    let mut listener = transport.listener_factory.create(ExternalListenerRequest {
        url: endpoint_url(server.iroh.id()).unwrap(),
        socket_context: Default::default(),
    });
    listener.listen().await.unwrap();

    // Saturate all 16 incoming bundle_sync permits with stalled peers that never open a stream.
    let mut stalled = Vec::with_capacity(16);
    for key in stall_keys {
        let ep = bind_client(key).await;
        let conn = ep.connect(server_addr.clone(), BUNDLE_ALPN).await.unwrap();
        stalled.push((ep, conn));
    }

    // Confirm the 17th bundle_sync peer observes CODE_SYNC_BUSY (all 16 slots are held).
    let busy_ep = bind_client(busy_key).await;
    let busy_conn = busy_ep
        .connect(server_addr.clone(), BUNDLE_ALPN)
        .await
        .unwrap();
    let busy_close = tokio::time::timeout(Duration::from_secs(3), busy_conn.closed())
        .await
        .expect("saturated bundle sync must fail fast with CODE_SYNC_BUSY");
    assert!(
        matches!(busy_close, ConnectionError::ApplicationClosed(ref f) if f.error_code == CODE_SYNC_BUSY),
        "expected CODE_SYNC_BUSY, got {busy_close:?}"
    );
    busy_ep.close().await;

    // While all 16 bundle_sync slots stay stalled, a normal PEER_ALPN mesh connection must
    // still connect and transfer packets without waiting on bundle_sync.
    let data_node = start_node(data_key, &admin_key, &b1, vec![BUNDLE_ALPN.to_vec()]).await;
    data_node.iroh.sync_peers(
        &[],
        &[PeerHint {
            id: server.iroh.id(),
            direct_addrs: vec![server.addr],
        }],
    );
    let data_transport =
        build_guarded_external_transport(&data_node.iroh, data_node.runtime.clone());
    let server_url = endpoint_url(server.iroh.id()).unwrap();
    let (client_tun, accepted) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            data_transport.connector.connect(&server_url),
            listener.accept()
        )
    })
    .await
    .expect("normal PEER_ALPN dial must not stall behind saturated bundle_sync");
    let client_tun = client_tun.unwrap();
    let NativeAcceptedTransport::Tunnel {
        tunnel: server_tun, ..
    } = accepted.unwrap()
    else {
        panic!("expected Tunnel from IrohSocketListener");
    };

    let (_c_rx, mut c_tx) = client_tun.split();
    let (mut s_rx, _s_tx) = server_tun.split();
    let mut ping = ZCPacket::new_with_payload(b"mesh-ping-ok");
    ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
    c_tx.send(ping).await.unwrap();
    let recv_pkt = tokio::time::timeout(Duration::from_secs(2), s_rx.next())
        .await
        .expect("data-plane packet must arrive promptly")
        .unwrap()
        .unwrap();
    assert_eq!(recv_pkt.payload(), b"mesh-ping-ok");

    // Release stalled peers and verify normal bundle sync recovers and applies exact b2.
    for (ep, conn) in stalled {
        conn.close(CODE_SYNC_FAILED, b"release");
        ep.close().await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let sync_conn = data_node
        .iroh
        .endpoint()
        .connect(server_addr, BUNDLE_ALPN)
        .await
        .unwrap();
    let send = write_bundle_uni(&sync_conn, b2.raw_bytes()).await;
    let reverse = read_bundle_uni(&sync_conn).await;
    assert_eq!(reverse, b1.raw_bytes());
    let _ = send.stopped().await;
    let closed = tokio::time::timeout(Duration::from_secs(3), sync_conn.closed())
        .await
        .unwrap();
    assert!(
        matches!(closed, ConnectionError::ApplicationClosed(ref f) if f.error_code == CODE_SYNC_DONE),
        "expected CODE_SYNC_DONE after sync recovery, got {closed:?}"
    );
    assert_eq!(server.runtime.store().current().raw_bytes(), b2.raw_bytes());

    drop(listener);
    data_node.iroh.close().await;
    server.iroh.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_sync_close_before_first_stream_attaches_preserves_bundle_and_releases_peer() {
    let admin_key = SecretKey::generate();
    let server_key = SecretKey::generate();
    let peer_key = SecretKey::generate();
    let devs = vec![
        (
            "server".to_owned(),
            server_key.public(),
            Ipv4Addr::new(10, 77, 0, 1),
        ),
        (
            "peer".to_owned(),
            peer_key.public(),
            Ipv4Addr::new(10, 77, 0, 2),
        ),
    ];
    let b1 = sign_bundle(&admin_key, 1, devs.clone());
    let b2 = sign_bundle(&admin_key, 2, devs);

    let server = start_node(server_key, &admin_key, &b1, vec![BUNDLE_ALPN.to_vec()]).await;
    let server_addr = EndpointAddr::new(server.iroh.id()).with_ip_addr(server.addr);
    let peer_ep = bind_client(peer_key).await;

    let (early_conn, incoming_early) = tokio::join!(
        async {
            peer_ep
                .connect(server_addr.clone(), BUNDLE_ALPN)
                .await
                .unwrap()
        },
        async {
            server
                .iroh
                .endpoint()
                .accept()
                .await
                .unwrap()
                .await
                .unwrap()
        }
    );
    let handle_task = tokio::spawn(server.runtime.clone().handle_incoming(incoming_early));
    early_conn.close(CODE_SYNC_FAILED, b"closed-before-stream");
    tokio::time::timeout(Duration::from_secs(3), handle_task)
        .await
        .expect("handle_incoming must exit promptly when peer closes before first stream")
        .unwrap();
    assert_eq!(server.runtime.store().current().raw_bytes(), b1.raw_bytes());

    let (conn2, incoming2) = tokio::join!(
        async { peer_ep.connect(server_addr, BUNDLE_ALPN).await.unwrap() },
        async {
            server
                .iroh
                .endpoint()
                .accept()
                .await
                .unwrap()
                .await
                .unwrap()
        }
    );
    let handle_task2 = tokio::spawn(server.runtime.clone().handle_incoming(incoming2));
    let send = write_bundle_uni(&conn2, b2.raw_bytes()).await;
    let reverse = read_bundle_uni(&conn2).await;
    assert_eq!(reverse, b1.raw_bytes());
    let _ = send.stopped().await;
    handle_task2.await.unwrap();
    assert_eq!(server.runtime.store().current().raw_bytes(), b2.raw_bytes());

    peer_ep.close().await;
    server.iroh.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_sync_close_after_enqueue_and_reverse_traffic_during_close() {
    let admin_key = SecretKey::generate();
    let server_key = SecretKey::generate();
    let peer_key = SecretKey::generate();
    let devs = vec![
        (
            "server".to_owned(),
            server_key.public(),
            Ipv4Addr::new(10, 77, 0, 1),
        ),
        (
            "peer".to_owned(),
            peer_key.public(),
            Ipv4Addr::new(10, 77, 0, 2),
        ),
    ];
    let b1 = sign_bundle(&admin_key, 1, devs.clone());
    let b2 = sign_bundle(&admin_key, 2, devs.clone());
    let b3 = sign_bundle(&admin_key, 3, devs);

    let server = start_node(server_key, &admin_key, &b1, vec![BUNDLE_ALPN.to_vec()]).await;
    let server_addr = EndpointAddr::new(server.iroh.id()).with_ip_addr(server.addr);
    let peer_ep = bind_client(peer_key).await;

    // 1. Peer enqueues b2 and closes immediately while server sends reverse b1.
    let (conn1, inc1) = tokio::join!(
        async {
            peer_ep
                .connect(server_addr.clone(), BUNDLE_ALPN)
                .await
                .unwrap()
        },
        async {
            server
                .iroh
                .endpoint()
                .accept()
                .await
                .unwrap()
                .await
                .unwrap()
        }
    );
    let task1 = tokio::spawn(server.runtime.clone().handle_incoming(inc1));
    let _enqueued = write_bundle_uni(&conn1, b2.raw_bytes()).await;
    conn1.close(CODE_SYNC_FAILED, b"abort-right-after-enqueue");
    tokio::time::timeout(Duration::from_secs(3), task1)
        .await
        .expect("server must finish promptly on peer close during reverse send")
        .unwrap();

    // 2. Full bidirectional exchange with reverse traffic and clean CODE_SYNC_DONE ack.
    let (conn2, inc2) = tokio::join!(
        async { peer_ep.connect(server_addr, BUNDLE_ALPN).await.unwrap() },
        async {
            server
                .iroh
                .endpoint()
                .accept()
                .await
                .unwrap()
                .await
                .unwrap()
        }
    );
    let task2 = tokio::spawn(server.runtime.clone().handle_incoming(inc2));
    let (send, reverse) = tokio::join!(
        write_bundle_uni(&conn2, b3.raw_bytes()),
        read_bundle_uni(&conn2)
    );
    assert!(reverse == b1.raw_bytes() || reverse == b2.raw_bytes());
    let _ = send.stopped().await;
    let closed = tokio::time::timeout(Duration::from_secs(3), conn2.closed())
        .await
        .unwrap();
    task2.await.unwrap();
    assert!(
        matches!(closed, ConnectionError::ApplicationClosed(ref f) if f.error_code == CODE_SYNC_DONE),
        "expected CODE_SYNC_DONE after full exchange, got {closed:?}"
    );
    assert_eq!(server.runtime.store().current().raw_bytes(), b3.raw_bytes());

    peer_ep.close().await;
    server.iroh.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_sync_cancellation_while_receiver_stalls_exits_promptly() {
    let admin_key = SecretKey::generate();
    let server_key = SecretKey::generate();
    let peer_key = SecretKey::generate();
    let devs = vec![
        (
            "server".to_owned(),
            server_key.public(),
            Ipv4Addr::new(10, 77, 0, 1),
        ),
        (
            "peer".to_owned(),
            peer_key.public(),
            Ipv4Addr::new(10, 77, 0, 2),
        ),
    ];
    let b1 = sign_bundle(&admin_key, 1, devs);

    let server = start_node(server_key, &admin_key, &b1, vec![BUNDLE_ALPN.to_vec()]).await;
    let cancel = CancellationToken::new();
    server
        .runtime
        .spawn_background_tasks_with_watcher(cancel.clone(), false);
    let server_addr = EndpointAddr::new(server.iroh.id()).with_ip_addr(server.addr);
    let peer_ep = bind_client(peer_key).await;

    let (conn, incoming) = tokio::join!(
        async { peer_ep.connect(server_addr, BUNDLE_ALPN).await.unwrap() },
        async {
            server
                .iroh
                .endpoint()
                .accept()
                .await
                .unwrap()
                .await
                .unwrap()
        }
    );
    let handle_task = tokio::spawn(server.runtime.clone().handle_incoming(incoming));

    let mut stalled_send = conn.open_uni().await.unwrap();
    stalled_send
        .write_all(&(4096u32).to_be_bytes())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(2), handle_task)
        .await
        .expect("cancellation must abort stalled bundle sync well before SYNC_TOTAL_TIMEOUT")
        .unwrap();
    let peer_closed = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    assert!(
        matches!(peer_closed, ConnectionError::ApplicationClosed(ref f) if f.error_code == CODE_SYNC_FAILED),
        "expected CODE_SYNC_FAILED on server cancel, got {peer_closed:?}"
    );
    assert_eq!(server.runtime.store().current().raw_bytes(), b1.raw_bytes());

    drop(stalled_send);
    peer_ep.close().await;
    server.iroh.close().await;
}
