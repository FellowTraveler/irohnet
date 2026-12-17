//! Ephemeral inviter QUIC server (`InviteServer`) handling one device enrollment.

use std::{net::Ipv4Addr, time::Duration};

use anyhow::{Context as _, anyhow, bail, ensure};
use iroh::{
    Endpoint, EndpointId, RelayMap, RelayMode, SecretKey,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use rand::RngCore as _;
use subtle::ConstantTimeEq as _;

use crate::{
    ENROLL_ALPN, bundle::SignedBundle, dns::validate_dns_tld, endpoint::validate_relay_auth_token,
    hex,
};

pub use super::wire::{ApprovalDecision, EnrolledDevice, InviteServerConfig, PendingJoin};
use super::{
    provisioning::now_unix_secs,
    token::InviteToken,
    wire::{
        CODE_ENROLL_ERROR, CODE_ENROLL_OK, ENROLL_HANDSHAKE_TIMEOUT, ENROLL_STEP_TIMEOUT,
        EnrollRequest, EnrollResponse, MAX_ENROLL_REQ_BYTES, MAX_INVALID_TOKEN_ATTEMPTS,
        collect_direct_addrs, read_framed_json, send_rejection, write_framed_json,
    },
};

/// Ephemeral iroh endpoint listening for a single joining device.
pub struct InviteServer {
    endpoint: Endpoint,
    invite: InviteToken,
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
    pub async fn accept_one_async<F, Fut>(self, mut approve_fn: F) -> anyhow::Result<EnrolledDevice>
    where
        F: FnMut(PendingJoin) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<ApprovalDecision>>,
    {
        let expires_at = self.invite.expires_at;
        let expected_secret = self.invite.secret;
        let mut invalid_token_attempts = 0usize;

        let result = loop {
            let now = now_unix_secs();
            if now >= expires_at {
                break Err(anyhow!("invite expired before a device joined"));
            }
            let remaining = Duration::from_secs(expires_at - now);
            let incoming = match tokio::time::timeout(remaining, self.endpoint.accept()).await {
                Ok(Some(inc)) => inc,
                Ok(None) => break Err(anyhow!("invite endpoint closed unexpectedly")),
                Err(_) => break Err(anyhow!("invite expired before a device joined")),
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

            let token_valid = hex::decode_fixed::<16>(&req.token_hex)
                .map(|offered| bool::from(offered.ct_eq(&expected_secret)))
                .unwrap_or(false);
            if !token_valid {
                tracing::warn!(peer = %remote_id.fmt_short(), "rejected enroll request with invalid token");
                send_rejection(&mut send, &conn, "invalid invite token", b"invalid token").await;
                invalid_token_attempts += 1;
                if invalid_token_attempts >= MAX_INVALID_TOKEN_ATTEMPTS {
                    break Err(anyhow!(
                        "aborting invite after {MAX_INVALID_TOKEN_ATTEMPTS} invalid token attempts"
                    ));
                }
                continue;
            }

            if now_unix_secs() >= expires_at {
                send_rejection(&mut send, &conn, "invite has expired", b"expired").await;
                break Err(anyhow!("invite expired"));
            }

            let pending = PendingJoin {
                endpoint_id: remote_id,
                requested_hostname: req.hostname,
            };

            let decision = match approve_fn(pending).await {
                Ok(decision) => decision,
                Err(err) => {
                    send_rejection(&mut send, &conn, &err.to_string(), b"approval error").await;
                    break Err(err);
                }
            };

            match decision {
                ApprovalDecision::Approve {
                    signed_bundle,
                    assigned_name,
                    assigned_ipv4,
                    dns_tld,
                } => {
                    break deliver_approved_bundle(
                        &mut send,
                        &conn,
                        remote_id,
                        *signed_bundle,
                        assigned_name,
                        assigned_ipv4,
                        dns_tld,
                    )
                    .await;
                }
                ApprovalDecision::Reject { reason } => {
                    send_rejection(&mut send, &conn, &reason, b"rejected").await;
                    break Err(anyhow!("enrollment rejected by admin: {reason}"));
                }
            }
        };

        self.endpoint.close().await;
        result
    }
}

async fn deliver_approved_bundle(
    send: &mut iroh::endpoint::SendStream,
    conn: &iroh::endpoint::Connection,
    remote_id: EndpointId,
    signed_bundle: SignedBundle,
    assigned_name: String,
    assigned_ipv4: Ipv4Addr,
    dns_tld: String,
) -> anyhow::Result<EnrolledDevice> {
    validate_dns_tld(&dns_tld)?;
    let bundle_signed = String::from_utf8(signed_bundle.raw_bytes().to_vec())
        .context("signed bundle is not valid UTF-8")?;
    let resp = EnrollResponse::Approved {
        bundle_signed,
        assigned_name: assigned_name.clone(),
        assigned_ipv4,
        dns_tld,
    };
    tokio::time::timeout(ENROLL_STEP_TIMEOUT, write_framed_json(send, &resp))
        .await
        .context("timed out sending enroll response")??;
    send.finish()
        .context("failed to finish enroll response stream")?;
    let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
    let close_err = tokio::time::timeout(Duration::from_secs(10), conn.closed())
        .await
        .context("timed out waiting for joiner verification acknowledgement")?;
    if let iroh::endpoint::ConnectionError::ApplicationClosed(ref frame) = close_err
        && frame.error_code != VarInt::from_u32(CODE_ENROLL_OK)
    {
        bail!(
            "joiner rejected delivered bundle (code {}): {}",
            frame.error_code,
            String::from_utf8_lossy(&frame.reason)
        );
    }
    let serial = signed_bundle.serial();
    Ok(EnrolledDevice {
        endpoint_id: remote_id,
        name: assigned_name,
        ipv4: assigned_ipv4,
        serial,
        signed_bundle,
    })
}
