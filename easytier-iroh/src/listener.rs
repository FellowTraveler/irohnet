//! External listener factory and [`SocketListener`] for incoming `iroh://`
//! peer connections.

use std::{fmt, sync::Arc};

use anyhow::{bail, ensure};
use async_trait::async_trait;
use easytier::instance::external_transport::NativeAcceptedTransport;
use easytier_core::{
    listener::{ExternalListenerFactory, ExternalListenerRequest},
    socket::SocketListener,
    tunnel::Tunnel,
};
use iroh::{
    Endpoint,
    endpoint::{Connection, VarInt},
};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    BUNDLE_ALPN, PEER_ALPN, SCHEME, endpoint_url, guard::MeshGuard, parse_endpoint_url,
    registry::ConnectionRegistry, tunnel::IrohTunnel,
};

/// Callback invoked for incoming connections negotiating [`BUNDLE_ALPN`].
pub type BundleConnectionHandler = Arc<dyn Fn(Connection) + Send + Sync>;

/// Maximum concurrent in-flight QUIC handshakes accepted by one listener.
const MAX_CONCURRENT_HANDSHAKES: usize = 32;

/// Bounded buffer of completed tunnels waiting to be handed to EasyTier.
const ACCEPTED_QUEUE_CAPACITY: usize = 32;

/// Registers the `iroh` scheme with EasyTier's native external listener seam.
#[derive(Clone)]
pub struct IrohListenerFactory {
    endpoint: Endpoint,
    mesh_guard: Option<Arc<MeshGuard>>,
    registry: Option<Arc<ConnectionRegistry>>,
    bundle_handler: Option<BundleConnectionHandler>,
}

impl fmt::Debug for IrohListenerFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohListenerFactory")
            .field("endpoint_id", &self.endpoint.id().to_string())
            .field("guarded", &self.mesh_guard.is_some())
            .field("tracked", &self.registry.is_some())
            .field("bundle_sync", &self.bundle_handler.is_some())
            .finish()
    }
}

impl IrohListenerFactory {
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            mesh_guard: None,
            registry: None,
            bundle_handler: None,
        }
    }

    pub fn with_m4(
        endpoint: Endpoint,
        mesh_guard: Arc<MeshGuard>,
        registry: Arc<ConnectionRegistry>,
        bundle_handler: Option<BundleConnectionHandler>,
    ) -> Self {
        Self {
            endpoint,
            mesh_guard: Some(mesh_guard),
            registry: Some(registry),
            bundle_handler,
        }
    }
}

impl ExternalListenerFactory<NativeAcceptedTransport> for IrohListenerFactory {
    fn supports_scheme(&self, scheme: &str) -> bool {
        scheme == SCHEME
    }

    fn create(
        &self,
        request: ExternalListenerRequest,
    ) -> Box<dyn SocketListener<Accepted = NativeAcceptedTransport>> {
        Box::new(IrohSocketListener {
            endpoint: self.endpoint.clone(),
            local_url: request.url,
            mesh_guard: self.mesh_guard.clone(),
            registry: self.registry.clone(),
            bundle_handler: self.bundle_handler.clone(),
            accepted_rx: None,
            cancel: CancellationToken::new(),
        })
    }
}

struct IrohSocketListener {
    endpoint: Endpoint,
    local_url: Url,
    mesh_guard: Option<Arc<MeshGuard>>,
    registry: Option<Arc<ConnectionRegistry>>,
    bundle_handler: Option<BundleConnectionHandler>,
    accepted_rx: Option<mpsc::Receiver<Box<dyn Tunnel>>>,
    cancel: CancellationToken,
}

impl fmt::Debug for IrohSocketListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohSocketListener")
            .field("local_url", &self.local_url)
            .finish_non_exhaustive()
    }
}

impl Drop for IrohSocketListener {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[async_trait]
impl SocketListener for IrohSocketListener {
    type Accepted = NativeAcceptedTransport;

    async fn listen(&mut self) -> anyhow::Result<()> {
        ensure!(
            self.accepted_rx.is_none(),
            "iroh listener {} is already listening",
            self.local_url
        );
        ensure!(
            !self.endpoint.is_closed(),
            "iroh endpoint is closed; cannot listen on {}",
            self.local_url
        );
        let requested_id = parse_endpoint_url(&self.local_url)?;
        let actual_id = self.endpoint.id();
        ensure!(
            requested_id == actual_id,
            "iroh listener URL {} does not match local endpoint ID {}",
            self.local_url,
            actual_id
        );

        let (tx, rx) = mpsc::channel(ACCEPTED_QUEUE_CAPACITY);
        let cancel = self.cancel.clone();
        let endpoint = self.endpoint.clone();
        tokio::spawn(accept_loop(
            endpoint,
            tx,
            self.mesh_guard.clone(),
            self.registry.clone(),
            self.bundle_handler.clone(),
            cancel,
        ));
        self.accepted_rx = Some(rx);
        Ok(())
    }

    async fn accept(&mut self) -> anyhow::Result<Self::Accepted> {
        let Some(rx) = self.accepted_rx.as_mut() else {
            bail!("iroh listener accept called before listen");
        };
        let Some(tunnel) = rx.recv().await else {
            bail!("iroh listener closed");
        };
        Ok(NativeAcceptedTransport::Tunnel {
            tunnel,
            local_url: self.local_url.clone(),
        })
    }

    fn local_url(&self) -> Url {
        self.local_url.clone()
    }
}

async fn accept_loop(
    endpoint: Endpoint,
    tx: mpsc::Sender<Box<dyn Tunnel>>,
    mesh_guard: Option<Arc<MeshGuard>>,
    registry: Option<Arc<ConnectionRegistry>>,
    bundle_handler: Option<BundleConnectionHandler>,
    cancel: CancellationToken,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let local_id = endpoint.id();

    loop {
        let incoming = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };

        let Ok(permit) = permits.clone().try_acquire_owned() else {
            tracing::warn!("refusing incoming iroh connection: handshake limit reached");
            incoming.refuse();
            continue;
        };

        const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        const ACCEPT_QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        const CODE_UNEXPECTED_ALPN: iroh::endpoint::VarInt =
            iroh::endpoint::VarInt::from_u32(0x1005);

        let tx = tx.clone();
        let mesh_guard = mesh_guard.clone();
        let registry = registry.clone();
        let bundle_handler = bundle_handler.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            // Keep the handshake permit alive through both the QUIC handshake AND
            // accept-queue reservation so a slow consumer cannot park unbounded tasks.
            let _permit = permit;
            let conn = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                timed = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming) => match timed {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(err)) => {
                        let clean = crate::sanitize_remote_text(&err.to_string(), 256);
                        tracing::debug!(err = %clean, "ignoring failed or rejected incoming iroh connection");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("timed out waiting for incoming iroh handshake");
                        return;
                    }
                },
            };

            if conn.alpn() == BUNDLE_ALPN {
                if let Some(handler) = bundle_handler {
                    handler(conn);
                } else {
                    tracing::debug!(
                        remote = %conn.remote_id().fmt_short(),
                        "closing incoming bundle sync connection (no handler configured)"
                    );
                    conn.close(CODE_UNEXPECTED_ALPN, b"bundle sync disabled");
                }
                return;
            }

            if conn.alpn() != PEER_ALPN {
                tracing::debug!(
                    remote = %conn.remote_id().fmt_short(),
                    alpn = %String::from_utf8_lossy(conn.alpn()),
                    "closing incoming iroh connection with unexpected ALPN"
                );
                conn.close(CODE_UNEXPECTED_ALPN, b"unexpected alpn");
                return;
            }

            // Reserve a queue slot BEFORE registering and spawning tunnel tasks
            // so backpressure cannot park unbounded tasks or leak connections.
            let slot = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    conn.close(iroh::endpoint::VarInt::from_u32(0), b"listener shutting down");
                    return;
                }
                res = tokio::time::timeout(ACCEPT_QUEUE_TIMEOUT, tx.reserve()) => match res {
                    Ok(Ok(slot)) => slot,
                    _ => {
                        tracing::warn!(
                            remote = %conn.remote_id().fmt_short(),
                            "dropping incoming iroh peer connection: accept queue full or closed"
                        );
                        conn.close(iroh::endpoint::VarInt::from_u32(0), b"accept queue full");
                        return;
                    }
                },
            };

            if let Some(ref reg) = registry
                && !reg.register(conn.clone())
            {
                tracing::debug!(
                    remote = %conn.remote_id().fmt_short(),
                    "closing incoming iroh connection: peer revoked during handshake"
                );
                return;
            }

            let Ok(remote_url) = endpoint_url(conn.remote_id()) else {
                tracing::error!(
                    remote = %conn.remote_id().fmt_short(),
                    "failed to format remote endpoint URL; closing incoming connection"
                );
                conn.close(VarInt::from_u32(0), b"invalid remote url");
                return;
            };
            let tunnel: Box<dyn Tunnel> = Box::new(IrohTunnel::new_with_guard(
                conn, local_id, remote_url, mesh_guard,
            ));
            slot.send(tunnel);
        });
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::{
        endpoint::{IrohEndpoint, IrohEndpointConfig},
        mdns::MdnsMode,
    };

    #[tokio::test]
    async fn factory_supports_only_iroh_scheme_and_checks_local_id() {
        let ep = IrohEndpoint::bind(IrohEndpointConfig {
            secret_key: SecretKey::generate(),
            relay_urls: Vec::new(),
            peers: Vec::new(),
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

        let factory = IrohListenerFactory::new(ep.endpoint().clone());
        assert!(factory.supports_scheme(SCHEME));
        assert!(!factory.supports_scheme("tcp"));
        assert!(!factory.supports_scheme("quic"));

        // Listening on a different endpoint ID must be rejected.
        let wrong_id = SecretKey::generate().public();
        let mut wrong_listener = factory.create(ExternalListenerRequest {
            url: endpoint_url(wrong_id).unwrap(),
            socket_context: Default::default(),
        });
        assert!(wrong_listener.listen().await.is_err());

        // Listening on own endpoint ID succeeds.
        let mut ok_listener = factory.create(ExternalListenerRequest {
            url: endpoint_url(ep.id()).unwrap(),
            socket_context: Default::default(),
        });
        ok_listener.listen().await.unwrap();
        assert_eq!(ok_listener.local_url(), endpoint_url(ep.id()).unwrap());

        drop(ok_listener);
        ep.close().await;
    }
}
