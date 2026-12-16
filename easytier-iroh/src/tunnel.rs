//! EasyTier [`Tunnel`] implementation backed by one [`iroh::endpoint::Connection`].
//!
//! - Small packets (`<= conn.max_datagram_size()`) travel as unreliable QUIC
//!   datagrams (no head-of-line blocking).
//! - Larger packets (up to [`MAX_FRAME_BYTES`](crate::framing::MAX_FRAME_BYTES))
//!   travel on a lazily opened unidirectional QUIC stream with a `u16` length
//!   prefix.
//! - A dedicated path watcher logs initial and updated direct-vs-relayed path
//!   selections from [`Connection::paths`] and [`Connection::path_events`].

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;

use easytier_core::{
    packet::{ZCPacket, ZCPacketType},
    tunnel::{SinkError, SinkItem, SplitTunnel, StreamItem, Tunnel, TunnelError},
};
use easytier_proto::common::TunnelInfo;
use futures::{Sink, Stream, StreamExt as _};
use iroh::{
    EndpointId, TransportAddr,
    endpoint::{Connection, PathEvent, SendDatagramError, SendStream, VarInt},
};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};
use url::Url;

use crate::{
    SCHEME, endpoint_url,
    framing::{
        CODE_FRAME_VIOLATION, FrameError, decode_zc_packet, encode_zc_packet, read_stream_frame,
        write_stream_frame,
    },
    guard::{GuardDecision, MeshGuard},
};

/// Bounded outbound and inbound packet queue depth per connection (spec §6).
const QUEUE_CAPACITY: usize = 128;

/// Bounded queue for oversized fallback uni-stream frames (decoupled from datagram sends).
const FALLBACK_QUEUE_CAPACITY: usize = 32;

/// Timeout for opening or writing to the oversized fallback stream.
const FALLBACK_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Close code used for normal local tunnel teardown.
const CODE_NORMAL_CLOSE: VarInt = VarInt::from_u32(0);

/// Cancels background tasks and closes the QUIC connection when the last
/// handle (`IrohTunnel`, stream, or sink) is dropped.
struct ConnectionGuard {
    conn: Connection,
    cancel: CancellationToken,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.conn.close(CODE_NORMAL_CLOSE, b"tunnel closed");
    }
}

struct TunnelParts {
    recv_rx: mpsc::Receiver<StreamItem>,
    send_tx: mpsc::Sender<SinkItem>,
}

/// One EasyTier [`Tunnel`] over an established iroh QUIC [`Connection`].
pub struct IrohTunnel {
    info: TunnelInfo,
    guard: Arc<ConnectionGuard>,
    parts: Mutex<Option<TunnelParts>>,
}

impl IrohTunnel {
    /// Wraps an established iroh [`Connection`] as an EasyTier tunnel.
    ///
    /// `local_id` and `remote_url` populate [`TunnelInfo`]. On outbound dials,
    /// `remote_url` MUST be the exact dialled `iroh://<endpoint-id>` URL so
    /// EasyTier's connector manager sees the connector as alive.
    pub fn new(conn: Connection, local_id: EndpointId, remote_url: Url) -> Self {
        Self::new_with_guard(conn, local_id, remote_url, None)
    }

    /// Wraps an established iroh [`Connection`] with an optional fail-closed
    /// [`MeshGuard`] enforcing packet-type, D4 address binding, D5 flags, and
    /// policy + conntrack checks on both directions.
    pub fn new_with_guard(
        conn: Connection,
        local_id: EndpointId,
        remote_url: Url,
        mesh_guard: Option<Arc<MeshGuard>>,
    ) -> Self {
        let local_url = endpoint_url(local_id);
        let info = TunnelInfo {
            tunnel_type: SCHEME.to_owned(),
            local_addr: Some(local_url.into()),
            remote_addr: Some(remote_url.into()),
            resolved_remote_addr: None,
        };

        let cancel = CancellationToken::new();
        let guard = Arc::new(ConnectionGuard {
            conn: conn.clone(),
            cancel: cancel.clone(),
        });

        let (send_tx, send_rx) = mpsc::channel(QUEUE_CAPACITY);
        let (recv_tx, recv_rx) = mpsc::channel(QUEUE_CAPACITY);
        let (fallback_tx, fallback_rx) = mpsc::channel(FALLBACK_QUEUE_CAPACITY);

        tokio::spawn(writer_loop(
            conn.clone(),
            send_rx,
            fallback_tx,
            mesh_guard.clone(),
            cancel.clone(),
        ));
        tokio::spawn(fallback_writer_loop(
            conn.clone(),
            fallback_rx,
            cancel.clone(),
        ));
        tokio::spawn(datagram_reader_loop(
            conn.clone(),
            recv_tx.clone(),
            mesh_guard.clone(),
            cancel.clone(),
        ));
        tokio::spawn(stream_reader_loop(
            conn.clone(),
            recv_tx,
            mesh_guard,
            cancel.clone(),
        ));
        tokio::spawn(path_logger_loop(conn, cancel));

        Self {
            info,
            guard,
            parts: Mutex::new(Some(TunnelParts { recv_rx, send_tx })),
        }
    }
}

impl Tunnel for IrohTunnel {
    fn split(&self) -> SplitTunnel {
        let Some(parts) = self.parts.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            tracing::error!("IrohTunnel::split called more than once; returning closed tunnel");
            let (send_tx, _send_rx) = mpsc::channel(1);
            let (_recv_tx, recv_rx) = mpsc::channel(1);
            return (
                Box::pin(IrohTunnelStream {
                    rx: recv_rx,
                    _guard: self.guard.clone(),
                }),
                Box::pin(IrohTunnelSink {
                    tx: PollSender::new(send_tx),
                    _guard: self.guard.clone(),
                }),
            );
        };

        let stream = IrohTunnelStream {
            rx: parts.recv_rx,
            _guard: self.guard.clone(),
        };
        let sink = IrohTunnelSink {
            tx: PollSender::new(parts.send_tx),
            _guard: self.guard.clone(),
        };
        (Box::pin(stream), Box::pin(sink))
    }

    fn info(&self) -> Option<TunnelInfo> {
        Some(self.info.clone())
    }
}

struct IrohTunnelStream {
    rx: mpsc::Receiver<StreamItem>,
    _guard: Arc<ConnectionGuard>,
}

impl Stream for IrohTunnelStream {
    type Item = StreamItem;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct IrohTunnelSink {
    tx: PollSender<SinkItem>,
    _guard: Arc<ConnectionGuard>,
}

impl Sink<SinkItem> for IrohTunnelSink {
    type Error = SinkError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.tx.poll_reserve(cx).map_err(|_| TunnelError::Shutdown)
    }

    fn start_send(mut self: Pin<&mut Self>, item: SinkItem) -> Result<(), Self::Error> {
        self.tx.send_item(item).map_err(|_| TunnelError::Shutdown)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.tx.close();
        self._guard.cancel.cancel();
        self._guard
            .conn
            .close(CODE_NORMAL_CLOSE, b"tunnel sink closed");
        Poll::Ready(Ok(()))
    }
}

async fn writer_loop(
    conn: Connection,
    mut send_rx: mpsc::Receiver<SinkItem>,
    fallback_tx: mpsc::Sender<Bytes>,
    mesh_guard: Option<Arc<MeshGuard>>,
    cancel: CancellationToken,
) {
    let remote = conn.remote_id();

    loop {
        let packet = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            packet = send_rx.recv() => match packet {
                Some(packet) => packet,
                None => break,
            },
        };

        if let Some(ref mg) = mesh_guard
            && let GuardDecision::Deny(reason) = mg.check_egress(remote, &packet)
        {
            tracing::debug!(remote = %remote.fmt_short(), ?reason, "mesh guard dropped outbound packet");
            continue;
        }

        let wire = match encode_zc_packet(packet) {
            Ok(wire) => wire,
            Err(err) => {
                tracing::warn!(remote = %remote.fmt_short(), %err, "dropping invalid outbound packet");
                continue;
            }
        };

        let fits_datagram = conn
            .max_datagram_size()
            .is_some_and(|max| wire.len() <= max);
        if fits_datagram {
            match conn.send_datagram(wire.clone()) {
                Ok(()) => continue,
                Err(
                    SendDatagramError::TooLarge
                    | SendDatagramError::Disabled
                    | SendDatagramError::UnsupportedByPeer,
                ) => {
                    // Path MTU shrunk or peer disabled datagrams; use stream fallback.
                }
                Err(SendDatagramError::ConnectionLost(err)) => {
                    tracing::debug!(remote = %remote.fmt_short(), %err, "iroh connection lost on datagram send");
                    cancel.cancel();
                    break;
                }
            }
        }

        // Non-blocking handoff to fallback uni-stream writer so Ping/Pong datagrams
        // are never head-of-line blocked behind a stalled stream write.
        if let Err(err) = fallback_tx.try_send(wire) {
            match err {
                mpsc::error::TrySendError::Full(_) => {
                    tracing::debug!(
                        remote = %remote.fmt_short(),
                        "dropping oversized outbound packet: fallback stream queue full"
                    );
                }
                mpsc::error::TrySendError::Closed(_) => {
                    cancel.cancel();
                    break;
                }
            }
        }
    }
}

async fn fallback_writer_loop(
    conn: Connection,
    mut fallback_rx: mpsc::Receiver<Bytes>,
    cancel: CancellationToken,
) {
    let remote = conn.remote_id();
    let mut fallback_stream: Option<SendStream> = None;

    loop {
        let wire = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            wire = fallback_rx.recv() => match wire {
                Some(wire) => wire,
                None => break,
            },
        };

        let stream = match fallback_stream.as_mut() {
            Some(stream) => stream,
            None => {
                let open_res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    timed = tokio::time::timeout(FALLBACK_STREAM_TIMEOUT, conn.open_uni()) => timed,
                };
                match open_res {
                    Ok(Ok(stream)) => {
                        tracing::debug!(
                            remote = %remote.fmt_short(),
                            packet_len = wire.len(),
                            max_datagram = ?conn.max_datagram_size(),
                            "opening iroh uni stream fallback for oversized packet"
                        );
                        fallback_stream.insert(stream)
                    }
                    Ok(Err(err)) => {
                        tracing::debug!(remote = %remote.fmt_short(), %err, "failed to open iroh fallback stream");
                        cancel.cancel();
                        conn.close(CODE_NORMAL_CLOSE, b"fallback open failed");
                        break;
                    }
                    Err(_) => {
                        tracing::warn!(remote = %remote.fmt_short(), "timed out opening iroh fallback stream");
                        cancel.cancel();
                        conn.close(CODE_NORMAL_CLOSE, b"fallback open timeout");
                        break;
                    }
                }
            }
        };

        let write_res = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            timed = tokio::time::timeout(FALLBACK_STREAM_TIMEOUT, write_stream_frame(stream, &wire)) => timed,
        };
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::debug!(remote = %remote.fmt_short(), %err, "iroh fallback stream write failed");
                cancel.cancel();
                conn.close(CODE_NORMAL_CLOSE, b"fallback write failed");
                break;
            }
            Err(_) => {
                tracing::warn!(remote = %remote.fmt_short(), "timed out writing iroh fallback stream");
                cancel.cancel();
                conn.close(CODE_NORMAL_CLOSE, b"fallback write timeout");
                break;
            }
        }
    }
}

async fn datagram_reader_loop(
    conn: Connection,
    recv_tx: mpsc::Sender<StreamItem>,
    mesh_guard: Option<Arc<MeshGuard>>,
    cancel: CancellationToken,
) {
    let remote = conn.remote_id();
    loop {
        let datagram = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = conn.read_datagram() => res,
        };
        match datagram {
            Ok(bytes) => match decode_zc_packet(bytes) {
                Ok(packet) => {
                    if let Some(ref mg) = mesh_guard
                        && let GuardDecision::Deny(reason) = mg.check_ingress(remote, &packet)
                    {
                        tracing::debug!(remote = %remote.fmt_short(), ?reason, "mesh guard dropped inbound datagram");
                        continue;
                    }
                    // Bounded queue: drop inbound datagrams on overflow (spec §6).
                    if recv_tx.try_send(Ok(packet)).is_err() {
                        tracing::trace!(
                            remote = %remote.fmt_short(),
                            "dropping inbound iroh datagram: queue full or closed"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        remote = %remote.fmt_short(),
                        %err,
                        "dropping malformed inbound iroh datagram"
                    );
                }
            },
            Err(err) => {
                if !cancel.is_cancelled() {
                    cancel.cancel();
                    let _ = recv_tx.try_send(Err(TunnelError::IOError(std::io::Error::other(err))));
                }
                break;
            }
        }
    }
}

async fn stream_reader_loop(
    conn: Connection,
    recv_tx: mpsc::Sender<StreamItem>,
    mesh_guard: Option<Arc<MeshGuard>>,
    cancel: CancellationToken,
) {
    let remote = conn.remote_id();
    loop {
        let mut stream = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = conn.accept_uni() => match res {
                Ok(stream) => stream,
                Err(_) => break,
            },
        };

        loop {
            let frame = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                res = read_stream_frame(&mut stream) => res,
            };
            match frame {
                Ok(Some(buf)) => {
                    let packet = ZCPacket::new_from_buf(buf, ZCPacketType::DummyTunnel);
                    if let Some(ref mg) = mesh_guard
                        && let GuardDecision::Deny(reason) = mg.check_ingress(remote, &packet)
                    {
                        tracing::debug!(remote = %remote.fmt_short(), ?reason, "mesh guard dropped inbound stream packet");
                        continue;
                    }
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        res = recv_tx.send(Ok(packet)) => {
                            if res.is_err() {
                                return;
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(FrameError::Io(io_err)) => {
                    tracing::debug!(
                        remote = %remote.fmt_short(),
                        %io_err,
                        "iroh fallback stream closed"
                    );
                    if !cancel.is_cancelled() {
                        cancel.cancel();
                        let _ = recv_tx.try_send(Err(TunnelError::IOError(io_err)));
                    }
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        remote = %remote.fmt_short(),
                        %err,
                        "closing iroh connection on stream framing violation"
                    );
                    cancel.cancel();
                    conn.close(CODE_FRAME_VIOLATION, b"frame violation");
                    let _ = recv_tx.try_send(Err(TunnelError::InvalidPacket(err.to_string())));
                    return;
                }
            }
        }
    }
}

async fn path_logger_loop(conn: Connection, cancel: CancellationToken) {
    let remote = conn.remote_id();
    // Subscribe before taking the initial snapshot so no transition is missed.
    let mut events = conn.path_events();
    log_selected_snapshot(&conn, remote);

    loop {
        let event = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            event = events.next() => match event {
                Some(event) => event,
                None => break,
            },
        };
        match event {
            PathEvent::Selected { remote_addr, .. } => {
                log_path_selected(remote, &remote_addr, conn.max_datagram_size());
            }
            PathEvent::Lagged { .. } => {
                log_selected_snapshot(&conn, remote);
            }
            _ => {}
        }
    }
}

fn log_selected_snapshot(conn: &Connection, remote: EndpointId) {
    let paths = conn.paths();
    if let Some(selected) = paths.iter().find(|path| path.is_selected()) {
        log_path_selected(remote, selected.remote_addr(), conn.max_datagram_size());
    }
}

fn log_path_selected(remote: EndpointId, addr: &TransportAddr, max_datagram: Option<usize>) {
    let kind = path_kind_label(addr);
    tracing::info!(
        remote = %remote.fmt_short(),
        path = kind,
        addr = %addr,
        max_datagram = ?max_datagram,
        "iroh peer path selected"
    );
}

pub(crate) fn path_kind_label(addr: &TransportAddr) -> &'static str {
    match addr {
        TransportAddr::Ip(_) => "direct",
        TransportAddr::Relay(_) => "relayed",
        _ => "other",
    }
}

#[cfg(test)]
#[path = "tunnel_tests.rs"]
mod tests;
