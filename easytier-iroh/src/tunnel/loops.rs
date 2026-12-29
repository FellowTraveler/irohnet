//! Background QUIC datagram/stream reader, writer, and path-logging loops for [`IrohTunnel`](super::IrohTunnel).

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use easytier_core::{
    packet::{ZCPacket, ZCPacketType},
    tunnel::{SinkItem, StreamItem, TunnelError},
};
use futures::StreamExt as _;
use iroh::{
    EndpointId, TransportAddr,
    endpoint::{Connection, PathEvent, SendDatagramError, SendStream, VarInt},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    framing::{
        CODE_FRAME_VIOLATION, FrameError, decode_zc_packet, encode_zc_packet, read_stream_frame,
        write_stream_frame,
    },
    guard::{GuardDecision, MeshGuard},
};

/// Timeout for opening or writing to the oversized fallback stream.
const FALLBACK_STREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Close code used for normal local tunnel teardown.
pub(super) const CODE_NORMAL_CLOSE: VarInt = VarInt::from_u32(0);

pub(super) async fn writer_loop(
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
                ) => {}
                Err(SendDatagramError::ConnectionLost(err)) => {
                    let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                    tracing::debug!(remote = %remote.fmt_short(), err = %clean, "iroh connection lost on datagram send");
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

pub(super) async fn fallback_writer_loop(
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
                        let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                        tracing::debug!(remote = %remote.fmt_short(), err = %clean, "failed to open iroh fallback stream");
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
                let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                tracing::debug!(remote = %remote.fmt_short(), err = %clean, "iroh fallback stream write failed");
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

pub(super) async fn datagram_reader_loop(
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
                    let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                    let _ =
                        recv_tx.try_send(Err(TunnelError::IOError(std::io::Error::other(clean))));
                }
                break;
            }
        }
    }
}

pub(super) async fn stream_reader_loop(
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
                    let clean_io = crate::sanitize_io_error(&io_err);
                    tracing::debug!(
                        remote = %remote.fmt_short(),
                        io_err = %clean_io,
                        "iroh fallback stream closed"
                    );
                    if !cancel.is_cancelled() {
                        cancel.cancel();
                        let _ = recv_tx.try_send(Err(TunnelError::IOError(clean_io)));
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

pub(super) async fn path_logger_loop(conn: Connection, cancel: CancellationToken) {
    let remote = conn.remote_id();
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
