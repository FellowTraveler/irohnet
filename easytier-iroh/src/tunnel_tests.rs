use std::time::Duration;

use easytier_core::packet::{PacketType, ZCPacket};
use futures::{SinkExt as _, StreamExt as _};
use iroh::SecretKey;

use super::*;
use crate::{
    PEER_ALPN,
    endpoint::{IrohEndpoint, IrohEndpointConfig, PeerHint},
    framing::{CODE_FRAME_VIOLATION, MAX_FRAME_BYTES, MIN_FRAME_BYTES},
    mdns::MdnsMode,
};

async fn connected_pair() -> (IrohEndpoint, IrohEndpoint, Connection, Connection) {
    let key_a = SecretKey::generate();
    let key_b = SecretKey::generate();
    let id_a = key_a.public();
    let id_b = key_b.public();

    let ep_a = IrohEndpoint::bind(IrohEndpointConfig {
        secret_key: key_a,
        relay_urls: Vec::new(),
        peers: vec![PeerHint {
            id: id_b,
            direct_addrs: Vec::new(),
        }],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        disable_ip_transports: false,
        require_relay_v3: false,
        relay_auth_token: None,
        excluded_cidrs: Vec::new(),
        mdns: MdnsMode::Off,
        extra_alpns: Vec::new(),
    })
    .await
    .unwrap();
    let addr_a = ep_a.endpoint().addr().ip_addrs().next().copied().unwrap();

    let ep_b = IrohEndpoint::bind(IrohEndpointConfig {
        secret_key: key_b,
        relay_urls: Vec::new(),
        peers: vec![PeerHint {
            id: id_a,
            direct_addrs: vec![addr_a],
        }],
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        disable_ip_transports: false,
        require_relay_v3: false,
        relay_auth_token: None,
        excluded_cidrs: Vec::new(),
        mdns: MdnsMode::Off,
        extra_alpns: Vec::new(),
    })
    .await
    .unwrap();

    let accept = tokio::spawn({
        let ep = ep_a.endpoint().clone();
        async move { ep.accept().await.unwrap().await.unwrap() }
    });
    let conn_b = ep_b.endpoint().connect(id_a, PEER_ALPN).await.unwrap();
    let conn_a = accept.await.unwrap();
    (ep_a, ep_b, conn_a, conn_b)
}

fn data_packet(from: u32, to: u32, payload: &[u8]) -> ZCPacket {
    let mut pkt = ZCPacket::new_with_payload(payload);
    pkt.fill_peer_manager_hdr(from, to, PacketType::Data as u8);
    pkt
}

#[tokio::test]
async fn small_datagrams_and_oversized_stream_fallback_both_round_trip() {
    let (ep_a, ep_b, conn_a, conn_b) = connected_pair().await;
    let url_a = endpoint_url(ep_a.id()).unwrap();
    let url_b = endpoint_url(ep_b.id()).unwrap();

    let tunnel_a = IrohTunnel::new(conn_a, ep_a.id(), url_b.clone());
    let tunnel_b = IrohTunnel::new(conn_b, ep_b.id(), url_a.clone());

    let info_b = tunnel_b.info().unwrap();
    assert_eq!(info_b.tunnel_type, SCHEME);
    assert_eq!(info_b.remote_addr.unwrap().url, url_a.as_str());
    assert_eq!(info_b.local_addr.unwrap().url, url_b.as_str());

    let (mut stream_a, mut sink_a) = tunnel_a.split();
    let (mut stream_b, mut sink_b) = tunnel_b.split();

    // Small packet fits in a QUIC datagram.
    let small_payload = vec![0x5a; 100];
    sink_b
        .send(data_packet(1, 2, &small_payload))
        .await
        .unwrap();
    let got_small = tokio::time::timeout(Duration::from_secs(5), stream_a.next())
        .await
        .expect("timed out waiting for small packet")
        .unwrap()
        .unwrap();
    assert_eq!(got_small.payload(), small_payload.as_slice());

    // Oversized packet (> max_datagram_size, <= MAX_FRAME_BYTES) uses the uni stream fallback.
    let large_payload = vec![0xa5; 2500];
    assert!(large_payload.len() + MIN_FRAME_BYTES <= MAX_FRAME_BYTES);
    sink_b
        .send(data_packet(2, 1, &large_payload))
        .await
        .unwrap();
    let got_large = tokio::time::timeout(Duration::from_secs(5), stream_a.next())
        .await
        .expect("timed out waiting for large fallback packet")
        .unwrap()
        .unwrap();
    assert_eq!(got_large.payload(), large_payload.as_slice());

    // Reverse direction (A -> B) works with max-sized frame.
    let max_payload = vec![0x3c; MAX_FRAME_BYTES - MIN_FRAME_BYTES];
    sink_a.send(data_packet(3, 4, &max_payload)).await.unwrap();
    let got_max = tokio::time::timeout(Duration::from_secs(5), stream_b.next())
        .await
        .expect("timed out waiting for reverse max frame")
        .unwrap()
        .unwrap();
    assert_eq!(got_max.payload(), max_payload.as_slice());

    drop((stream_a, sink_a, stream_b, sink_b, tunnel_a, tunnel_b));
    ep_a.close().await;
    ep_b.close().await;
}

#[tokio::test]
async fn oversized_fallback_frame_closes_connection_with_frame_violation() {
    let (ep_a, ep_b, conn_a, conn_b) = connected_pair().await;
    let tunnel_a = IrohTunnel::new(conn_a, ep_a.id(), endpoint_url(ep_b.id()).unwrap());
    let (_stream_a, _sink_a) = tunnel_a.split();

    // Send a raw uni stream declaring frame length = MAX_FRAME_BYTES + 1.
    let mut uni = conn_b.open_uni().await.unwrap();
    let bad_len = (MAX_FRAME_BYTES + 1) as u16;
    uni.write_all(&bad_len.to_be_bytes()).await.unwrap();

    let close_err = tokio::time::timeout(Duration::from_secs(5), conn_b.closed())
        .await
        .expect("connection should close on oversized stream frame");
    assert!(
        matches!(
            close_err,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
                if frame.error_code == CODE_FRAME_VIOLATION
        ),
        "expected CODE_FRAME_VIOLATION, got {close_err:?}"
    );

    drop((_stream_a, _sink_a, tunnel_a));
    ep_a.close().await;
    ep_b.close().await;
}
