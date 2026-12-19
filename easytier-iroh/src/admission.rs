//! Deny-by-default peer admission implemented via iroh [`EndpointHooks`].
//!
//! Checks both outbound (`before_connect`) and completed TLS handshakes
//! (`after_handshake`) against an allowlist of [`EndpointId`]s. In M2 the
//! allowlist is populated from the node's peer config; in M4 it is replaced
//! atomically whenever a new signed membership bundle arrives.

use std::{
    collections::HashSet,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use iroh::{
    EndpointAddr, EndpointId,
    endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, VarInt},
};

use crate::BUNDLE_ALPN;

/// Application close code sent when `after_handshake` rejects an unlisted peer.
pub const CODE_PEER_NOT_ALLOWED: VarInt = VarInt::from_u32(0x1001);

const REASON_PEER_NOT_ALLOWED: &[u8] = b"peer not allowed";

/// Thread-safe, deny-by-default set of allowed remote [`EndpointId`]s.
///
/// Cloning shares the same underlying set so callers (and M4 bundle updates)
/// can mutate the allowlist after installing a clone on the [`iroh::Endpoint`].
#[derive(Debug, Clone, Default)]
pub struct PeerAllowlist {
    allowed: Arc<RwLock<HashSet<EndpointId>>>,
    allow_provisional_bundle: Arc<AtomicBool>,
}

impl PeerAllowlist {
    /// Creates an allowlist containing the given peer IDs. An empty iterator
    /// denies all peers.
    pub fn new(allowed: impl IntoIterator<Item = EndpointId>) -> Self {
        Self {
            allowed: Arc::new(RwLock::new(allowed.into_iter().collect())),
            allow_provisional_bundle: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Enables or disables provisional inbound QUIC handshakes on
    /// [`BUNDLE_ALPN`] for unlisted peers so newly enrolled devices can present
    /// an admin-signed newer bundle to bootstrap themselves into the mesh.
    /// Data-plane [`PEER_ALPN`](crate::PEER_ALPN) connections and all outbound
    /// dials remain strictly allowlist-gated.
    pub fn set_allow_provisional_bundle(&self, enabled: bool) {
        self.allow_provisional_bundle
            .store(enabled, Ordering::Release);
    }

    pub fn allows_provisional_bundle(&self) -> bool {
        self.allow_provisional_bundle.load(Ordering::Acquire)
    }

    /// Returns `true` if `id` is currently admitted.
    pub fn is_allowed(&self, id: &EndpointId) -> bool {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    /// Atomically replaces the allowlist with `allowed`.
    pub fn replace(&self, allowed: impl IntoIterator<Item = EndpointId>) {
        let next: HashSet<EndpointId> = allowed.into_iter().collect();
        *self.allowed.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    /// Returns a snapshot of all currently admitted peer IDs.
    pub fn snapshot(&self) -> HashSet<EndpointId> {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl EndpointHooks for PeerAllowlist {
    async fn before_connect(
        &self,
        remote_addr: &EndpointAddr,
        _alpn: &[u8],
    ) -> BeforeConnectOutcome {
        if self.is_allowed(&remote_addr.id) {
            BeforeConnectOutcome::Accept
        } else {
            tracing::warn!(
                remote = %remote_addr.id.fmt_short(),
                "blocking outbound iroh connection to unlisted peer"
            );
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let remote = conn.remote_id();
        if self.is_allowed(&remote) {
            AfterHandshakeOutcome::Accept
        } else if self.allows_provisional_bundle() && conn.alpn() == BUNDLE_ALPN {
            tracing::debug!(
                remote = %remote.fmt_short(),
                "admitting provisional unlisted peer on bundle sync ALPN for signed-bundle verification"
            );
            AfterHandshakeOutcome::Accept
        } else {
            tracing::warn!(
                remote = %remote.fmt_short(),
                "rejecting iroh peer not in allowlist"
            );
            AfterHandshakeOutcome::Reject {
                error_code: CODE_PEER_NOT_ALLOWED,
                reason: REASON_PEER_NOT_ALLOWED.to_vec(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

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
                // Keep accepting until we get a valid connection; rejected ones
                // return an error from `incoming.await`.
                loop {
                    let incoming = server.accept().await?;
                    if let Ok(conn) = incoming.await {
                        return Some(conn);
                    }
                }
            }
        });

        // Unlisted client must be rejected after handshake.
        let denied_result = tokio::time::timeout(
            Duration::from_secs(5),
            denied_client.connect(server_addr.clone(), PEER_ALPN),
        )
        .await
        .expect("denied connect timed out");
        if let Ok(conn) = denied_result {
            // Even if client-side connect resolved before server's CONNECTION_CLOSE
            // arrived, the connection must promptly close with CODE_PEER_NOT_ALLOWED.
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

        // Listed client must succeed and be handed to the server application.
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

        // Outbound before_connect must still reject unlisted peers even on BUNDLE_ALPN.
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

        // Data-plane PEER_ALPN must still reject unlisted peer with CODE_PEER_NOT_ALLOWED.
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

        // Provisional BUNDLE_ALPN must admit the unlisted peer for signed-bundle verification.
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
}
