use std::net::SocketAddr;

use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{QuicTransportConfig, VarInt, presets},
};

use super::*;

const TEST_ALPN: &[u8] = b"irohnet/bundle-wire-test/1";

async fn bind_loopback_endpoint_with_window(
    alpns: Vec<Vec<u8>>,
    stream_receive_window: Option<VarInt>,
) -> Endpoint {
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(alpns)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap();
    if let Some(window) = stream_receive_window {
        let transport = QuicTransportConfig::builder()
            .stream_receive_window(window)
            .build();
        builder = builder.transport_config(transport);
    }
    builder.bind().await.unwrap()
}

async fn bind_loopback_endpoint(alpns: Vec<Vec<u8>>) -> Endpoint {
    bind_loopback_endpoint_with_window(alpns, None).await
}

async fn connect_pair_with_server_window(
    stream_receive_window: Option<VarInt>,
) -> (Endpoint, Endpoint, Connection, Connection) {
    let server_ep =
        bind_loopback_endpoint_with_window(vec![TEST_ALPN.to_vec()], stream_receive_window).await;
    let client_ep = bind_loopback_endpoint(Vec::new()).await;
    let server_addr = EndpointAddr::new(server_ep.id())
        .with_ip_addr(server_ep.bound_sockets().into_iter().next().unwrap());

    let (client_conn, server_conn) = tokio::join!(
        async { client_ep.connect(server_addr, TEST_ALPN).await.unwrap() },
        async { server_ep.accept().await.unwrap().await.unwrap() }
    );
    (client_ep, server_ep, client_conn, server_conn)
}

async fn connect_pair() -> (Endpoint, Endpoint, Connection, Connection) {
    connect_pair_with_server_window(None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_bundle_stream_fails_when_peer_stops_after_length_prefix() {
    for stop_code in [VarInt::from_u32(7), VarInt::from_u32(0)] {
        // Bound the server's QUIC stream receive window below payload size so
        // the sender cannot finish and receive FIN ACK before `recv.stop()`.
        let (client_ep, server_ep, client_conn, server_conn) =
            connect_pair_with_server_window(Some(VarInt::from_u32(16 * 1024))).await;
        let payload = vec![0xA5u8; 64 * 1024];

        let server_task = tokio::spawn(async move {
            let mut recv = server_conn.accept_uni().await.unwrap();
            let mut len_buf = [0u8; 4];
            recv.read_exact(&mut len_buf).await.unwrap();
            recv.stop(stop_code).unwrap();
            // Keep connection alive briefly so STOP_SENDING arrives cleanly.
            tokio::time::sleep(Duration::from_millis(100)).await;
            server_conn.close(CODE_SYNC_FAILED, b"stopped");
        });

        let err = send_bundle_stream(&client_conn, &payload)
            .await
            .expect_err("peer STOP_SENDING must not be reported as successful delivery");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("stopped") || msg.contains("lost"),
            "unexpected error for stop_code={stop_code}: {msg}"
        );

        server_task.await.unwrap();
        client_ep.close().await;
        server_ep.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_exchange_with_immediate_clean_close_succeeds() {
    let (client_ep, server_ep, client_conn, server_conn) = connect_pair().await;
    let client_payload = vec![0x11u8; 48 * 1024];
    let server_payload = vec![0x22u8; 48 * 1024];

    let server_payload_send = server_payload.clone();
    let expected_client = client_payload.clone();
    let server_task = tokio::spawn(async move {
        let (send_res, recv_res) = tokio::join!(
            send_bundle_stream(&server_conn, &server_payload_send),
            recv_bundle_stream(&server_conn)
        );
        let got = recv_res.expect("server must read full client bundle");
        assert_eq!(got, expected_client);
        send_res.expect("server send must succeed");
        // Immediately close with CODE_SYNC_DONE right after both directions complete.
        server_conn.close(CODE_SYNC_DONE, b"bundle sync done");
    });

    let (send_res, recv_res) = tokio::join!(
        send_bundle_stream(&client_conn, &client_payload),
        recv_bundle_stream(&client_conn)
    );
    let got = recv_res.expect("client must read full server bundle");
    assert_eq!(got, server_payload);
    send_res.expect("client send must succeed even on immediate CODE_SYNC_DONE close");

    server_task.await.unwrap();
    client_ep.close().await;
    server_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_bundle_stream_fails_on_error_close_code_or_connection_loss() {
    for close_code in [CODE_SYNC_BUSY, CODE_SYNC_FAILED] {
        let (client_ep, server_ep, client_conn, server_conn) = connect_pair().await;
        let payload = vec![0x5Au8; 64 * 1024];

        // Close with a non-DONE application code before reading the bundle stream.
        server_conn.close(close_code, b"rejected");

        let err = send_bundle_stream(&client_conn, &payload)
            .await
            .expect_err("non-DONE connection close before ack must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("lost") || msg.contains("closed") || msg.contains("failed"),
            "unexpected error for close_code={close_code}: {msg}"
        );

        client_ep.close().await;
        server_ep.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_bundle_stream_rejects_trailing_bytes() {
    let (client_ep, server_ep, client_conn, server_conn) = connect_pair().await;
    let sender = tokio::spawn(async move {
        let mut s = client_conn.open_uni().await.unwrap();
        let body = b"hello-bundle";
        s.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s.write_all(body).await.unwrap();
        s.write_all(b"!").await.unwrap();
        s.finish().unwrap();
        let _ = s.stopped().await;
    });

    let err = recv_bundle_stream(&server_conn)
        .await
        .expect_err("trailing bytes after length-prefixed payload must be rejected");
    assert!(
        err.to_string().contains("trailing"),
        "unexpected error: {err:#}"
    );

    sender.await.unwrap();
    client_ep.close().await;
    server_ep.close().await;
}
