//! EasyTier [`Tunnel`] implementation backed by one [`iroh::endpoint::Connection`].
//!
//! - Small packets (`<= conn.max_datagram_size()`) travel as unreliable QUIC
//!   datagrams (no head-of-line blocking).
//! - Larger packets (up to [`MAX_FRAME_BYTES`](crate::framing::MAX_FRAME_BYTES))
//!   travel on a lazily opened unidirectional QUIC stream with a `u16` length
//!   prefix.
//! - A dedicated path watcher logs initial and updated direct-vs-relayed path
//!   selections from [`Connection::paths`] and [`Connection::path_events`].

mod loops;

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use easytier_core::tunnel::{SinkError, SinkItem, SplitTunnel, StreamItem, Tunnel, TunnelError};
use easytier_proto::common::TunnelInfo;
use futures::{Sink, Stream};
use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};
use url::Url;

use self::loops::{
    CODE_NORMAL_CLOSE, datagram_reader_loop, fallback_writer_loop, path_logger_loop,
    stream_reader_loop, writer_loop,
};
use crate::{SCHEME, endpoint_url, guard::MeshGuard};

pub(crate) use self::loops::path_kind_label;

/// Bounded outbound and inbound packet queue depth per connection (spec §6).
const QUEUE_CAPACITY: usize = 128;

/// Bounded queue for oversized fallback uni-stream frames (decoupled from datagram sends).
const FALLBACK_QUEUE_CAPACITY: usize = 32;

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
        let local_addr = endpoint_url(local_id).ok().map(Into::into);
        let info = TunnelInfo {
            tunnel_type: SCHEME.to_owned(),
            local_addr,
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

#[cfg(test)]
#[path = "../tunnel_tests.rs"]
mod tests;
