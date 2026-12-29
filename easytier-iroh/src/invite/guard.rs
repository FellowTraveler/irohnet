//! Per-peer cooldown tracking, PSK strike limits, and remote-text sanitization for enrollment.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use iroh::{Endpoint, EndpointId};

use super::wire::{EnrolledDevice, MAX_INVALID_TOKEN_ATTEMPTS};

const PEER_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_COOLDOWN_PEERS: usize = 256;
const MAX_TRACKED_REJECTED_PEERS: usize = 256;

/// Sanitizes untrusted remote text (hostnames, close reasons, rejection messages)
/// by stripping control characters / ANSI escapes and capping length.
pub(super) fn sanitize_remote_text(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Tracks per-peer probe cooldowns, global valid-token PSK strike limits,
/// previously rejected peers, and already-committed enrollments for re-delivery.
#[derive(Default)]
pub(super) struct InviteSessionState {
    invalid_psk_attempts: usize,
    peer_cooldowns: HashMap<EndpointId, Instant>,
    rejected_peers: HashSet<EndpointId>,
    enrolled_peers: HashMap<EndpointId, (EnrolledDevice, String)>,
    enrolled_list: Vec<EnrolledDevice>,
}

impl InviteSessionState {
    pub(super) fn enrolled_len(&self) -> usize {
        self.enrolled_list.len()
    }

    pub(super) fn has_enrollments(&self) -> bool {
        !self.enrolled_list.is_empty()
    }

    pub(super) fn into_enrolled(self) -> Vec<EnrolledDevice> {
        self.enrolled_list
    }

    pub(super) fn is_in_cooldown(&mut self, peer: EndpointId, now: Instant) -> bool {
        if let Some(&until) = self.peer_cooldowns.get(&peer) {
            if now < until {
                return true;
            }
            self.peer_cooldowns.remove(&peer);
        }
        false
    }

    pub(super) fn record_peer_probe(&mut self, peer: EndpointId, now: Instant) {
        self.peer_cooldowns.retain(|_, until| *until > now);
        if self.peer_cooldowns.len() >= MAX_COOLDOWN_PEERS
            && !self.peer_cooldowns.contains_key(&peer)
            && let Some(oldest) = self
                .peer_cooldowns
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(&id, _)| id)
        {
            self.peer_cooldowns.remove(&oldest);
        }
        self.peer_cooldowns.insert(peer, now + PEER_COOLDOWN);
    }

    /// Records a failed PSK proof from a peer that ALREADY proved possession of
    /// the invite token. Returns `true` when the global PSK strike limit is hit.
    pub(super) fn record_invalid_psk(&mut self, peer: EndpointId, now: Instant) -> bool {
        self.record_peer_probe(peer, now);
        self.invalid_psk_attempts = self.invalid_psk_attempts.saturating_add(1);
        self.invalid_psk_attempts >= MAX_INVALID_TOKEN_ATTEMPTS
    }

    pub(super) fn is_rejected(&self, peer: &EndpointId) -> bool {
        self.rejected_peers.contains(peer)
    }

    pub(super) fn mark_rejected(&mut self, peer: EndpointId) {
        if self.rejected_peers.len() < MAX_TRACKED_REJECTED_PEERS {
            self.rejected_peers.insert(peer);
        }
    }

    pub(super) fn committed_for(&self, peer: &EndpointId) -> Option<&(EnrolledDevice, String)> {
        self.enrolled_peers.get(peer)
    }

    pub(super) fn record_committed(&mut self, device: EnrolledDevice, dns_tld: String) {
        self.enrolled_peers
            .insert(device.endpoint_id, (device.clone(), dns_tld));
        self.enrolled_list.push(device);
    }
}

pub(super) fn collect_direct_addrs(endpoint: &Endpoint, explicit_bind: bool) -> Vec<SocketAddr> {
    if explicit_bind {
        let bound: Vec<SocketAddr> = endpoint
            .bound_sockets()
            .into_iter()
            .filter(|a| !a.ip().is_unspecified())
            .collect();
        if !bound.is_empty() {
            return bound;
        }
    }
    let mut addrs: Vec<SocketAddr> = endpoint
        .addr()
        .ip_addrs()
        .copied()
        .filter(|a| is_usable_direct_ip(a.ip()))
        .collect();
    addrs.sort();
    addrs.dedup();
    addrs.truncate(8);
    addrs
}

fn is_usable_direct_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || is_cgnat)
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

pub(super) enum AuthConnOutcome {
    Authenticated {
        conn: iroh::endpoint::Connection,
        send: iroh::endpoint::SendStream,
        remote_id: EndpointId,
        requested_hostname: String,
        psk_matched: bool,
    },
    Continue,
    Abort(anyhow::Error),
}

pub(super) async fn accept_and_auth_joiner(
    incoming: iroh::endpoint::Incoming,
    deadline: Instant,
    expected_secret: &[u8; 16],
    expected_psk: Option<&str>,
    inviter_id: EndpointId,
    state: &mut InviteSessionState,
) -> AuthConnOutcome {
    use super::wire::{
        AuthFailure, CODE_ENROLL_ERROR, ENROLL_HANDSHAKE_TIMEOUT, ENROLL_STEP_TIMEOUT,
        EnrollRequest, MAX_ENROLL_REQ_BYTES, read_framed_json, send_rejection, verify_enroll_auth,
    };
    use crate::admission::{CODE_PQ_REQUIRED, is_pq_hybrid_handshake};

    let hs_timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(ENROLL_HANDSHAKE_TIMEOUT);
    let conn = match tokio::time::timeout(hs_timeout, incoming).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "incoming invite QUIC handshake failed (continuing)");
            return AuthConnOutcome::Continue;
        }
        Err(_) => {
            tracing::warn!("timed out incoming invite QUIC handshake (continuing)");
            return AuthConnOutcome::Continue;
        }
    };

    let remote_id = conn.remote_id();
    if !is_pq_hybrid_handshake(&conn) {
        tracing::warn!(peer = %remote_id.fmt_short(), "rejecting invite peer without X25519MLKEM768 key exchange");
        conn.close(CODE_PQ_REQUIRED, b"post-quantum key exchange required");
        return AuthConnOutcome::Continue;
    }
    if state.is_in_cooldown(remote_id, Instant::now()) {
        conn.close(CODE_ENROLL_ERROR.into(), b"rate limited");
        return AuthConnOutcome::Continue;
    }
    tracing::info!(peer = %remote_id.fmt_short(), "joining device connected");
    let step_timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(ENROLL_STEP_TIMEOUT);

    let (mut send, mut recv) = match tokio::time::timeout(step_timeout, conn.accept_bi()).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            tracing::warn!(peer = %remote_id.fmt_short(), error = %err, "failed to accept enroll stream");
            conn.close(CODE_ENROLL_ERROR.into(), b"stream error");
            return AuthConnOutcome::Continue;
        }
        Err(_) => {
            tracing::warn!(peer = %remote_id.fmt_short(), "timed out waiting for enroll stream");
            state.record_peer_probe(remote_id, Instant::now());
            conn.close(CODE_ENROLL_ERROR.into(), b"stream timeout");
            return AuthConnOutcome::Continue;
        }
    };

    let req: EnrollRequest = match tokio::time::timeout(
        step_timeout,
        read_framed_json(&mut recv, MAX_ENROLL_REQ_BYTES),
    )
    .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(err)) => {
            tracing::warn!(peer = %remote_id.fmt_short(), error = %err, "malformed enroll request");
            state.record_peer_probe(remote_id, Instant::now());
            send_rejection(
                &mut send,
                &conn,
                "malformed enrollment request",
                b"malformed",
            )
            .await;
            return AuthConnOutcome::Continue;
        }
        Err(_) => {
            tracing::warn!(peer = %remote_id.fmt_short(), "timed out reading enroll request");
            state.record_peer_probe(remote_id, Instant::now());
            conn.close(CODE_ENROLL_ERROR.into(), b"read timeout");
            return AuthConnOutcome::Continue;
        }
    };

    let psk_matched = match verify_enroll_auth(
        &req,
        expected_secret,
        expected_psk,
        inviter_id,
        remote_id,
    ) {
        Ok(matched) => matched,
        Err((kind, reason, tag)) => {
            tracing::warn!(peer = %remote_id.fmt_short(), reason, "rejected enroll request");
            send_rejection(&mut send, &conn, reason, tag).await;
            match kind {
                AuthFailure::InvalidToken => state.record_peer_probe(remote_id, Instant::now()),
                AuthFailure::InvalidPsk => {
                    if state.record_invalid_psk(remote_id, Instant::now()) {
                        return AuthConnOutcome::Abort(anyhow::anyhow!(
                            "aborting invite after {MAX_INVALID_TOKEN_ATTEMPTS} invalid PSK attempts"
                        ));
                    }
                }
            }
            return AuthConnOutcome::Continue;
        }
    };

    AuthConnOutcome::Authenticated {
        conn,
        send,
        remote_id,
        requested_hostname: sanitize_remote_text(&req.hostname, 64),
        psk_matched,
    }
}
