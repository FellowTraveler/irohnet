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

use crate::{BUNDLE_ALPN, PEER_ALPN};

/// Application close code sent when `after_handshake` rejects an unlisted peer.
pub const CODE_PEER_NOT_ALLOWED: VarInt = VarInt::from_u32(0x1001);

/// Application close code sent when a QUIC peer did not negotiate hybrid
/// post-quantum key exchange (`X25519MLKEM768`).
pub const CODE_PQ_REQUIRED: VarInt = VarInt::from_u32(0x1007);

const REASON_PEER_NOT_ALLOWED: &[u8] = b"peer not allowed";
const REASON_PQ_REQUIRED: &[u8] = b"post-quantum key exchange required";

/// Returns `true` iff `conn` negotiated hybrid post-quantum `X25519MLKEM768`
/// key exchange during the TLS 1.3 QUIC handshake.
pub fn is_pq_hybrid_handshake(conn: &Connection) -> bool {
    let Some(hs) = conn.handshake_data() else {
        return false;
    };
    let Ok(data) = hs.downcast::<noq::crypto::rustls::HandshakeData>() else {
        return false;
    };
    data.negotiated_key_exchange_group == Some(rustls::NamedGroup::X25519MLKEM768)
}

/// Thread-safe, deny-by-default set of allowed remote [`EndpointId`]s.
///
/// Cloning shares the same underlying set so callers (and M4 bundle updates)
/// can mutate the allowlist after installing a clone on the [`iroh::Endpoint`].
#[derive(Debug, Clone, Default)]
pub struct PeerAllowlist {
    allowed: Arc<RwLock<HashSet<EndpointId>>>,
    /// Optional stricter subset permitted to open/accept data-plane [`PEER_ALPN`]
    /// tunnels (populated from `CompiledPolicy::policy_peers` in signed-bundle mode).
    /// `None` preserves static-mode behavior where all `allowed` peers may use `PEER_ALPN`.
    peer_allowed: Arc<RwLock<Option<HashSet<EndpointId>>>>,
    allow_provisional_bundle: Arc<AtomicBool>,
}

impl PeerAllowlist {
    /// Creates an allowlist containing the given peer IDs. An empty iterator
    /// denies all peers.
    pub fn new(allowed: impl IntoIterator<Item = EndpointId>) -> Self {
        Self {
            allowed: Arc::new(RwLock::new(allowed.into_iter().collect())),
            peer_allowed: Arc::new(RwLock::new(None)),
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

    /// Returns `true` if `id` is currently admitted as a mesh member (e.g. for bundle gossip).
    pub fn is_allowed(&self, id: &EndpointId) -> bool {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    /// Restricts [`PEER_ALPN`] data-plane tunnels to the specified subset of
    /// enrolled members while keeping [`BUNDLE_ALPN`] gossip open to all members.
    pub fn set_peer_allowed(&self, allowed: impl IntoIterator<Item = EndpointId>) {
        let next: HashSet<EndpointId> = allowed.into_iter().collect();
        *self.peer_allowed.write().unwrap_or_else(|e| e.into_inner()) = Some(next);
    }

    /// Returns `true` if `id` is permitted to open or accept a [`PEER_ALPN`] tunnel.
    pub fn is_peer_allowed(&self, id: &EndpointId) -> bool {
        if !self.is_allowed(id) {
            return false;
        }
        match self
            .peer_allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(peers) => peers.contains(id),
            None => true,
        }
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
        alpn: &[u8],
    ) -> BeforeConnectOutcome {
        let permitted = if alpn == PEER_ALPN {
            self.is_peer_allowed(&remote_addr.id)
        } else {
            self.is_allowed(&remote_addr.id)
        };
        if permitted {
            BeforeConnectOutcome::Accept
        } else {
            tracing::warn!(
                remote = %remote_addr.id.fmt_short(),
                alpn = %String::from_utf8_lossy(alpn),
                "blocking outbound iroh connection to disallowed peer"
            );
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let remote = conn.remote_id();
        if !is_pq_hybrid_handshake(conn) {
            tracing::warn!(
                remote = %remote.fmt_short(),
                "rejecting iroh peer that did not negotiate X25519MLKEM768 key exchange"
            );
            return AfterHandshakeOutcome::Reject {
                error_code: CODE_PQ_REQUIRED,
                reason: REASON_PQ_REQUIRED.to_vec(),
            };
        }
        let alpn = conn.alpn();
        if alpn == PEER_ALPN {
            if self.is_peer_allowed(&remote) {
                AfterHandshakeOutcome::Accept
            } else {
                tracing::warn!(
                    remote = %remote.fmt_short(),
                    "rejecting PEER_ALPN connection from peer not permitted by policy"
                );
                AfterHandshakeOutcome::Reject {
                    error_code: CODE_PEER_NOT_ALLOWED,
                    reason: REASON_PEER_NOT_ALLOWED.to_vec(),
                }
            }
        } else if self.is_allowed(&remote) {
            AfterHandshakeOutcome::Accept
        } else if self.allows_provisional_bundle() && alpn == BUNDLE_ALPN {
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
#[path = "admission_tests.rs"]
mod tests;
