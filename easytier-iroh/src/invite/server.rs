//! Ephemeral inviter QUIC server (`InviteServer`) handling one device enrollment.

use std::time::Duration;

use anyhow::{Context as _, anyhow, ensure};
use iroh::{
    Endpoint, RelayMap, RelayMode, SecretKey,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use rand::RngCore as _;

use crate::{
    ENROLL_ALPN,
    admission::{CODE_PQ_REQUIRED, is_pq_hybrid_handshake},
    endpoint::validate_relay_auth_token,
};

pub use super::wire::{ApprovalDecision, EnrolledDevice, InviteServerConfig, PendingJoin};
use super::{
    provisioning::now_unix_secs,
    token::InviteToken,
    wire::{
        CODE_ENROLL_ERROR, ENROLL_HANDSHAKE_TIMEOUT, ENROLL_STEP_TIMEOUT, EnrollRequest,
        MAX_ENROLL_REQ_BYTES, MAX_INVALID_TOKEN_ATTEMPTS, collect_direct_addrs,
        deliver_approved_bundle, read_framed_json, send_rejection, verify_enroll_auth,
    },
};

/// Ephemeral iroh endpoint listening for one or more joining devices.
pub struct InviteServer {
    endpoint: Endpoint,
    invite: InviteToken,
    psk: Option<String>,
    relay_online: bool,
}

impl InviteServer {
    /// Binds an ephemeral iroh endpoint and constructs its one-time [`InviteToken`].
    pub async fn bind(config: InviteServerConfig) -> anyhow::Result<Self> {
        let mut secret = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut secret);

        if let Some(ref tok) = config.relay_auth_token {
            validate_relay_auth_token(tok)?;
        }
        if let Some(ref psk) = config.psk {
            ensure!(!psk.is_empty(), "invite PSK must not be empty");
        }
        let relay_mode = if config.relay_urls.is_empty() {
            RelayMode::Disabled
        } else {
            let mut map = RelayMap::from_iter(config.relay_urls.clone());
            if let Some(ref tok) = config.relay_auth_token {
                map = map.with_auth_token(tok.clone());
            }
            RelayMode::Custom(map)
        };

        let transport_config = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(VarInt::from_u32(1))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .build();

        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .relay_mode(relay_mode)
            .alpns(vec![ENROLL_ALPN.to_vec()])
            .transport_config(transport_config);

        if let Some(bind_addr) = config.bind_addr {
            builder = builder
                .clear_ip_transports()
                .bind_addr(bind_addr)
                .with_context(|| format!("invalid inviter bind address {bind_addr}"))?;
        }

        let endpoint = builder
            .bind()
            .await
            .context("failed to bind ephemeral invite endpoint")?;

        let relay_online = if !config.relay_urls.is_empty() {
            match tokio::time::timeout(Duration::from_secs(10), endpoint.online()).await {
                Ok(()) => true,
                Err(_) => {
                    tracing::warn!(
                        inviter = %endpoint.id(),
                        "timed out connecting invite endpoint to relay; LAN direct_addrs will still be included"
                    );
                    false
                }
            }
        } else {
            false
        };

        let direct_addrs = if !config.direct_addrs.is_empty() {
            config.direct_addrs
        } else {
            collect_direct_addrs(&endpoint, config.bind_addr.is_some())
        };

        ensure!(
            !config.relay_urls.is_empty() || !direct_addrs.is_empty(),
            "invite has neither relay_urls nor reachable direct_addrs; pass --relay or --direct-addr"
        );

        let expires_at = now_unix_secs().saturating_add(config.ttl.as_secs().max(1));
        let invite = InviteToken {
            inviter: endpoint.id(),
            admin_pubkey: config.admin_pubkey,
            secret,
            expires_at,
            relay_urls: config.relay_urls,
            direct_addrs,
            network_name: config.network_name,
            suggested_name: config.suggested_name,
            relay_auth_token: config.relay_auth_token,
        };

        Ok(Self {
            endpoint,
            invite,
            psk: config.psk,
            relay_online,
        })
    }

    /// Returns the generated [`InviteToken`] to share as a link or QR code.
    pub fn invite(&self) -> &InviteToken {
        &self.invite
    }

    /// Returns whether the ephemeral invite endpoint connected to a configured relay.
    pub fn relay_online(&self) -> bool {
        self.relay_online
    }

    /// Waits for one valid joining device, invokes `approve_fn`, delivers the signed
    /// bundle over QUIC, waits for verified delivery confirmation, and closes.
    pub async fn accept_one<F>(self, mut approve_fn: F) -> anyhow::Result<EnrolledDevice>
    where
        F: FnMut(PendingJoin) -> anyhow::Result<ApprovalDecision>,
    {
        self.accept_one_async(|pending| {
            let res = approve_fn(pending);
            async move { res }
        })
        .await
    }

    /// Async variant of [`Self::accept_one`].
    pub async fn accept_one_async<F, Fut>(self, approve_fn: F) -> anyhow::Result<EnrolledDevice>
    where
        F: FnMut(PendingJoin) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<ApprovalDecision>>,
    {
        let mut enrolled = self
            .accept_many_async(Some(1), approve_fn, |_| async { Ok(()) })
            .await?;
        enrolled
            .pop()
            .ok_or_else(|| anyhow!("invite ended without enrolling a device"))
    }

    /// Accepts up to `max_uses` devices (`None` = unlimited until expiration),
    /// invoking `approve_fn` for each authenticated joiner and `on_enrolled`
    /// immediately after each verified QUIC bundle delivery.
    pub async fn accept_many_async<F, Fut, G, Gut>(
        self,
        max_uses: Option<usize>,
        approve_fn: F,
        on_enrolled: G,
    ) -> anyhow::Result<Vec<EnrolledDevice>>
    where
        F: FnMut(PendingJoin) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<ApprovalDecision>>,
        G: FnMut(&EnrolledDevice) -> Gut,
        Gut: std::future::Future<Output = anyhow::Result<()>>,
    {
        self.accept_many_with_finalize(max_uses, approve_fn, on_enrolled, || {})
            .await
    }

    /// Like [`Self::accept_many_async`], invoking `on_finalize` after every
    /// approval attempt completes (whether delivered, rejected, or failed) so
    /// callers holding cross-process locks can release them reliably.
    pub async fn accept_many_with_finalize<F, Fut, G, Gut, H>(
        self,
        max_uses: Option<usize>,
        mut approve_fn: F,
        mut on_enrolled: G,
        mut on_finalize: H,
    ) -> anyhow::Result<Vec<EnrolledDevice>>
    where
        F: FnMut(PendingJoin) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<ApprovalDecision>>,
        G: FnMut(&EnrolledDevice) -> Gut,
        Gut: std::future::Future<Output = anyhow::Result<()>>,
        H: FnMut(),
    {
        let expires_at = self.invite.expires_at;
        let expected_secret = self.invite.secret;
        let inviter_id = self.invite.inviter;
        let mut invalid_token_attempts = 0usize;
        let mut enrolled_list = Vec::new();

        let result = loop {
            if let Some(limit) = max_uses
                && enrolled_list.len() >= limit
            {
                break Ok(enrolled_list);
            }
            let now = now_unix_secs();
            if now >= expires_at {
                if !enrolled_list.is_empty() || max_uses.is_none() {
                    break Ok(enrolled_list);
                }
                break Err(anyhow!("invite expired before a device joined"));
            }
            let remaining = Duration::from_secs(expires_at - now);
            let incoming = match tokio::time::timeout(remaining, self.endpoint.accept()).await {
                Ok(Some(inc)) => inc,
                Ok(None) => break Err(anyhow!("invite endpoint closed unexpectedly")),
                Err(_) => {
                    if !enrolled_list.is_empty() || max_uses.is_none() {
                        break Ok(enrolled_list);
                    }
                    break Err(anyhow!("invite expired before a device joined"));
                }
            };

            let hs_timeout = Duration::from_secs(expires_at.saturating_sub(now_unix_secs()).max(1))
                .min(ENROLL_HANDSHAKE_TIMEOUT);
            let conn = match tokio::time::timeout(hs_timeout, incoming).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "incoming invite QUIC handshake failed (continuing)");
                    continue;
                }
                Err(_) => {
                    tracing::warn!("timed out incoming invite QUIC handshake (continuing)");
                    continue;
                }
            };

            let remote_id = conn.remote_id();
            if !is_pq_hybrid_handshake(&conn) {
                tracing::warn!(peer = %remote_id.fmt_short(), "rejecting invite peer without X25519MLKEM768 key exchange");
                conn.close(CODE_PQ_REQUIRED, b"post-quantum key exchange required");
                continue;
            }
            tracing::info!(peer = %remote_id.fmt_short(), "joining device connected");
            let step_timeout =
                Duration::from_secs(expires_at.saturating_sub(now_unix_secs()).max(1))
                    .min(ENROLL_STEP_TIMEOUT);

            let (mut send, mut recv) = match tokio::time::timeout(step_timeout, conn.accept_bi())
                .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    tracing::warn!(peer = %remote_id.fmt_short(), error = %err, "failed to accept enroll stream");
                    conn.close(CODE_ENROLL_ERROR.into(), b"stream error");
                    continue;
                }
                Err(_) => {
                    tracing::warn!(peer = %remote_id.fmt_short(), "timed out waiting for enroll stream");
                    conn.close(CODE_ENROLL_ERROR.into(), b"stream timeout");
                    continue;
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
                    send_rejection(
                        &mut send,
                        &conn,
                        "malformed enrollment request",
                        b"malformed",
                    )
                    .await;
                    invalid_token_attempts += 1;
                    if invalid_token_attempts >= MAX_INVALID_TOKEN_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_INVALID_TOKEN_ATTEMPTS} invalid enrollment attempts"
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    tracing::warn!(peer = %remote_id.fmt_short(), "timed out reading enroll request");
                    conn.close(CODE_ENROLL_ERROR.into(), b"read timeout");
                    continue;
                }
            };

            let psk_matched = match verify_enroll_auth(
                &req,
                &expected_secret,
                self.psk.as_deref(),
                inviter_id,
                remote_id,
            ) {
                Ok(matched) => matched,
                Err((reason, tag)) => {
                    tracing::warn!(peer = %remote_id.fmt_short(), reason, "rejected enroll request");
                    send_rejection(&mut send, &conn, reason, tag).await;
                    invalid_token_attempts += 1;
                    if invalid_token_attempts >= MAX_INVALID_TOKEN_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_INVALID_TOKEN_ATTEMPTS} invalid auth attempts"
                        ));
                    }
                    continue;
                }
            };

            if now_unix_secs() >= expires_at {
                send_rejection(&mut send, &conn, "invite has expired", b"expired").await;
                if !enrolled_list.is_empty() || max_uses.is_none() {
                    break Ok(enrolled_list);
                }
                break Err(anyhow!("invite expired"));
            }

            let pending = PendingJoin {
                endpoint_id: remote_id,
                requested_hostname: req.hostname,
                psk_matched,
            };

            let decision = match approve_fn(pending).await {
                Ok(decision) => decision,
                Err(err) => {
                    on_finalize();
                    send_rejection(&mut send, &conn, &err.to_string(), b"approval error").await;
                    if max_uses == Some(1) {
                        break Err(err);
                    }
                    tracing::warn!(peer = %remote_id.fmt_short(), %err, "enrollment approval error (continuing batch)");
                    continue;
                }
            };

            match decision {
                ApprovalDecision::Approve {
                    signed_bundle,
                    assigned_name,
                    assigned_ipv4,
                    dns_tld,
                } => {
                    let delivered = deliver_approved_bundle(
                        &mut send,
                        &conn,
                        remote_id,
                        *signed_bundle,
                        assigned_name,
                        assigned_ipv4,
                        dns_tld,
                    )
                    .await;
                    match delivered {
                        Ok(device) => {
                            let commit_res = on_enrolled(&device).await;
                            on_finalize();
                            commit_res?;
                            enrolled_list.push(device);
                        }
                        Err(err) => {
                            on_finalize();
                            if max_uses == Some(1) {
                                break Err(err);
                            }
                            tracing::warn!(peer = %remote_id.fmt_short(), %err, "bundle delivery failed (continuing batch)");
                        }
                    }
                }
                ApprovalDecision::Reject { reason } => {
                    on_finalize();
                    send_rejection(&mut send, &conn, &reason, b"rejected").await;
                    if max_uses == Some(1) {
                        break Err(anyhow!("enrollment rejected by admin: {reason}"));
                    }
                    tracing::info!(peer = %remote_id.fmt_short(), %reason, "rejected joiner (continuing batch)");
                }
            }
        };

        self.endpoint.close().await;
        result
    }
}
