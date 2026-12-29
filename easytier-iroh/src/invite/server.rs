//! Ephemeral inviter QUIC server (`InviteServer`) handling one device enrollment.

use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, ensure};
use iroh::{
    Endpoint, RelayMap, RelayMode, SecretKey,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use rand::RngCore as _;

use crate::{ENROLL_ALPN, endpoint::validate_relay_auth_token};

pub use super::wire::{ApprovalDecision, EnrolledDevice, InviteServerConfig, PendingJoin};
use super::{
    guard::{AuthConnOutcome, InviteSessionState, accept_and_auth_joiner, collect_direct_addrs},
    provisioning::now_unix_secs,
    token::InviteToken,
    wire::{deliver_approved_bundle, send_rejection},
};

/// Ephemeral iroh endpoint listening for one or more joining devices.
pub struct InviteServer {
    endpoint: Endpoint,
    invite: InviteToken,
    deadline: Instant,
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

        let ttl = Duration::from_secs(config.ttl.as_secs().max(1));
        let expires_at = now_unix_secs().saturating_add(ttl.as_secs());
        let deadline = Instant::now() + ttl;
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
            deadline,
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
        let deadline = self.deadline;
        let expected_secret = self.invite.secret;
        let inviter_id = self.invite.inviter;
        let mut state = InviteSessionState::default();

        let result = loop {
            if let Some(limit) = max_uses
                && state.enrolled_len() >= limit
            {
                break Ok(state.into_enrolled());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if state.has_enrollments() || max_uses.is_none() {
                    break Ok(state.into_enrolled());
                }
                break Err(anyhow!("invite expired before a device joined"));
            }
            let incoming = match tokio::time::timeout(remaining, self.endpoint.accept()).await {
                Ok(Some(inc)) => inc,
                Ok(None) => break Err(anyhow!("invite endpoint closed unexpectedly")),
                Err(_) => {
                    if state.has_enrollments() || max_uses.is_none() {
                        break Ok(state.into_enrolled());
                    }
                    break Err(anyhow!("invite expired before a device joined"));
                }
            };

            let (conn, mut send, remote_id, requested_hostname, psk_matched) =
                match accept_and_auth_joiner(
                    incoming,
                    deadline,
                    &expected_secret,
                    self.psk.as_deref(),
                    inviter_id,
                    &mut state,
                )
                .await
                {
                    AuthConnOutcome::Authenticated {
                        conn,
                        send,
                        remote_id,
                        requested_hostname,
                        psk_matched,
                    } => (conn, send, remote_id, requested_hostname, psk_matched),
                    AuthConnOutcome::Continue => continue,
                    AuthConnOutcome::Abort(err) => break Err(err),
                };

            if Instant::now() >= deadline {
                send_rejection(&mut send, &conn, "invite has expired", b"expired").await;
                if state.has_enrollments() || max_uses.is_none() {
                    break Ok(state.into_enrolled());
                }
                break Err(anyhow!("invite expired"));
            }

            // Re-deliver an already-committed enrollment verbatim without consuming max_uses.
            if let Some((prev, prev_tld)) = state.committed_for(&remote_id).cloned() {
                if let Err(err) = deliver_approved_bundle(
                    &mut send,
                    &conn,
                    remote_id,
                    prev.signed_bundle,
                    prev.name,
                    prev.ipv4,
                    prev_tld,
                )
                .await
                {
                    let clean = super::guard::sanitize_remote_text(&err.to_string(), 256);
                    tracing::warn!(peer = %remote_id.fmt_short(), err = %clean, "bundle re-delivery failed");
                }
                continue;
            }
            if state.is_rejected(&remote_id) {
                send_rejection(
                    &mut send,
                    &conn,
                    "enrollment previously declined for this device",
                    b"rejected",
                )
                .await;
                continue;
            }

            let pending = PendingJoin {
                endpoint_id: remote_id,
                requested_hostname,
                psk_matched,
            };

            let remaining = deadline.saturating_duration_since(Instant::now());
            let decision = match tokio::time::timeout(remaining, approve_fn(pending)).await {
                Ok(Ok(decision)) => decision,
                Ok(Err(err)) => {
                    on_finalize();
                    send_rejection(&mut send, &conn, &err.to_string(), b"approval error").await;
                    if max_uses == Some(1) {
                        break Err(err);
                    }
                    tracing::warn!(peer = %remote_id.fmt_short(), %err, "enrollment approval error (continuing batch)");
                    continue;
                }
                Err(_) => {
                    on_finalize();
                    send_rejection(&mut send, &conn, "invite has expired", b"expired").await;
                    if state.has_enrollments() || max_uses.is_none() {
                        break Ok(state.into_enrolled());
                    }
                    break Err(anyhow!("invite expired waiting for approval"));
                }
            };

            if Instant::now() >= deadline {
                on_finalize();
                send_rejection(&mut send, &conn, "invite has expired", b"expired").await;
                if state.has_enrollments() || max_uses.is_none() {
                    break Ok(state.into_enrolled());
                }
                break Err(anyhow!("invite expired before delivery"));
            }

            match decision {
                ApprovalDecision::Approve {
                    signed_bundle,
                    assigned_name,
                    assigned_ipv4,
                    dns_tld,
                } => {
                    let device = EnrolledDevice {
                        endpoint_id: remote_id,
                        name: assigned_name.clone(),
                        ipv4: assigned_ipv4,
                        serial: signed_bundle.serial(),
                        signed_bundle: (*signed_bundle).clone(),
                    };
                    // Commit serial + bundle to disk BEFORE sending the signed bundle on the wire
                    // so a joiner that drops before ACK cannot cause serial reuse or bypass max_uses.
                    let commit_res = on_enrolled(&device).await;
                    on_finalize();
                    if let Err(err) = commit_res {
                        send_rejection(
                            &mut send,
                            &conn,
                            "failed to persist enrollment",
                            b"commit error",
                        )
                        .await;
                        break Err(err);
                    }
                    state.record_committed(device, dns_tld.clone());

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
                    if let Err(err) = delivered {
                        if max_uses == Some(1) {
                            break Err(err);
                        }
                        tracing::warn!(
                            peer = %remote_id.fmt_short(),
                            %err,
                            "bundle committed but delivery ACK failed (device may retry within invite window)"
                        );
                    }
                }
                ApprovalDecision::Reject { reason } => {
                    on_finalize();
                    state.mark_rejected(remote_id);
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
