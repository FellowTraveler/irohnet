//! Live QUIC enrollment rendezvous protocol (`InviteServer` and `join_with_invite`).

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context as _, anyhow, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
    address_lookup::MemoryLookup,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::{
    ENROLL_ALPN,
    bundle::{MAX_BUNDLE_BYTES, SignedBundle},
    dns::validate_dns_tld,
    hex,
};

use super::{
    provisioning::{now_unix_secs, sanitize_device_name},
    token::InviteToken,
};

const MAX_ENROLL_REQ_BYTES: usize = 4 * 1024;
const MAX_ENROLL_RESP_BYTES: usize = MAX_BUNDLE_BYTES * 2 + 8 * 1024;
const READ_CHUNK_BYTES: usize = 16 * 1024;
const ENROLL_STEP_TIMEOUT: Duration = Duration::from_secs(10);
const ENROLL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_INVALID_TOKEN_ATTEMPTS: usize = 5;
const CODE_ENROLL_OK: u32 = 0;
const CODE_ENROLL_ERROR: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    token_hex: String,
    hostname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum EnrollResponse {
    Approved {
        bundle_signed: String,
        assigned_name: String,
        assigned_ipv4: Ipv4Addr,
        dns_tld: String,
    },
    Rejected {
        reason: String,
    },
}

/// Information presented to the admin when a joining device connects with a valid token.
#[derive(Debug, Clone)]
pub struct PendingJoin {
    pub endpoint_id: EndpointId,
    pub requested_hostname: String,
}

/// Admin's decision after inspecting a [`PendingJoin`].
pub enum ApprovalDecision {
    Approve {
        signed_bundle: Box<SignedBundle>,
        assigned_name: String,
        assigned_ipv4: Ipv4Addr,
        dns_tld: String,
    },
    Reject {
        reason: String,
    },
}

/// Summary returned to the inviter after successfully enrolling a device.
#[derive(Debug, Clone)]
pub struct EnrolledDevice {
    pub endpoint_id: EndpointId,
    pub name: String,
    pub ipv4: Ipv4Addr,
    pub serial: u64,
    pub signed_bundle: SignedBundle,
}

/// Configuration for creating a one-time [`InviteServer`].
#[derive(Debug, Clone)]
pub struct InviteServerConfig {
    pub admin_pubkey: PublicKey,
    pub network_name: String,
    pub suggested_name: Option<String>,
    pub relay_urls: Vec<RelayUrl>,
    pub direct_addrs: Vec<SocketAddr>,
    pub bind_addr: Option<SocketAddr>,
    pub ttl: Duration,
}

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

        let relay_mode = if config.relay_urls.is_empty() {
            RelayMode::Disabled
        } else {
            RelayMode::Custom(RelayMap::from_iter(config.relay_urls.clone()))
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
                    validate_dns_tld(&dns_tld)?;
                    let bundle_signed = String::from_utf8(signed_bundle.raw_bytes().to_vec())
                        .context("signed bundle is not valid UTF-8")?;
                    let resp = EnrollResponse::Approved {
                        bundle_signed,
                        assigned_name: assigned_name.clone(),
                        assigned_ipv4,
                        dns_tld,
                    };
                    tokio::time::timeout(ENROLL_STEP_TIMEOUT, write_framed_json(&mut send, &resp))
                        .await
                        .context("timed out sending enroll response")??;
                    send.finish()
                        .context("failed to finish enroll response stream")?;
                    // Wait for the joiner to receive and verify the signed bundle and
                    // acknowledge with clean close (CODE_ENROLL_OK) before committing.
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
                    break Ok(EnrolledDevice {
                        endpoint_id: remote_id,
                        name: assigned_name,
                        ipv4: assigned_ipv4,
                        serial,
                        signed_bundle: *signed_bundle,
                    });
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

/// Verified bundle and assignment returned to a joining device by [`join_with_invite`].
#[derive(Debug, Clone)]
pub struct JoinOutcome {
    pub signed_bundle: SignedBundle,
    pub assigned_name: String,
    pub assigned_ipv4: Ipv4Addr,
    pub dns_tld: String,
}

/// Connects to an inviter using `invite` and `device_secret`, verifies the
/// returned signed bundle against `invite.admin_pubkey`, and confirms ownership.
pub async fn join_with_invite(
    invite: &InviteToken,
    device_secret: SecretKey,
    hostname: &str,
) -> anyhow::Result<JoinOutcome> {
    let now = now_unix_secs();
    ensure!(
        !invite.is_expired_at(now),
        "invite link has expired; ask the admin to generate a fresh invite"
    );
    let clean_hostname = sanitize_device_name(hostname)?;
    let local_id = device_secret.public();

    let relay_mode = if invite.relay_urls.is_empty() {
        RelayMode::Disabled
    } else {
        RelayMode::Custom(RelayMap::from_iter(invite.relay_urls.clone()))
    };

    let lookup = MemoryLookup::new();
    let addrs = invite
        .relay_urls
        .iter()
        .cloned()
        .map(TransportAddr::Relay)
        .chain(invite.direct_addrs.iter().copied().map(TransportAddr::Ip));
    lookup.add_endpoint_info(EndpointAddr::from_parts(invite.inviter, addrs));

    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(device_secret)
        .relay_mode(relay_mode)
        .address_lookup(lookup)
        .bind()
        .await
        .context("failed to bind local iroh endpoint for join")?;

    let outcome = async {
        if !invite.relay_urls.is_empty()
            && tokio::time::timeout(Duration::from_secs(10), endpoint.online())
                .await
                .is_err()
        {
            tracing::warn!(
                "timed out connecting to relay during join; attempting direct/cached paths"
            );
        }

        let conn = tokio::time::timeout(
            ENROLL_HANDSHAKE_TIMEOUT,
            endpoint.connect(invite.inviter, ENROLL_ALPN),
        )
        .await
        .context("timed out connecting to inviter")?
        .context("failed to connect to inviter endpoint")?;

        let (mut send, mut recv) = tokio::time::timeout(ENROLL_STEP_TIMEOUT, conn.open_bi())
            .await
            .context("timed out opening enrollment stream")?
            .context("failed to open enrollment stream")?;

        let req = EnrollRequest {
            token_hex: hex::encode(&invite.secret),
            hostname: clean_hostname,
        };
        tokio::time::timeout(ENROLL_STEP_TIMEOUT, write_framed_json(&mut send, &req))
            .await
            .context("timed out sending enrollment request")??;
        send.finish().context("failed to finish enroll request")?;

        let approval_wait = Duration::from_secs(
            invite
                .expires_at
                .saturating_sub(now_unix_secs())
                .clamp(60, 3600),
        );
        let resp: EnrollResponse = tokio::time::timeout(
            approval_wait,
            read_framed_json(&mut recv, MAX_ENROLL_RESP_BYTES),
        )
        .await
        .context("timed out waiting for admin approval")?
        .context("failed to read enrollment response")?;

        match resp {
            EnrollResponse::Rejected { reason } => {
                conn.close(CODE_ENROLL_ERROR.into(), b"rejected");
                bail!("inviter rejected enrollment: {reason}");
            }
            EnrollResponse::Approved {
                bundle_signed,
                assigned_name,
                assigned_ipv4,
                dns_tld,
            } => {
                let verified_res = (|| -> anyhow::Result<JoinOutcome> {
                    validate_dns_tld(&dns_tld).context("inviter returned invalid dns_tld")?;
                    let verified =
                        SignedBundle::verify_bytes(bundle_signed.as_bytes(), &invite.admin_pubkey)
                            .context(
                                "received bundle failed signature verification against invite admin_pubkey",
                            )?;
                    let self_dev = verified
                        .payload()
                        .device_by_id(&local_id)
                        .ok_or_else(|| {
                            anyhow!(
                                "verified bundle does not contain this device's endpoint_id {local_id}"
                            )
                        })?;
                    ensure!(
                        self_dev.ipv4 == assigned_ipv4 && self_dev.name == assigned_name,
                        "inviter metadata ({assigned_name} / {assigned_ipv4}) does not match signed bundle ({} / {})",
                        self_dev.name,
                        self_dev.ipv4
                    );
                    Ok(JoinOutcome {
                        signed_bundle: verified,
                        assigned_name,
                        assigned_ipv4,
                        dns_tld,
                    })
                })();
                match verified_res {
                    Ok(outcome) => {
                        conn.close(CODE_ENROLL_OK.into(), b"enroll-ok");
                        Ok(outcome)
                    }
                    Err(err) => {
                        conn.close(CODE_ENROLL_ERROR.into(), b"verification-failed");
                        Err(err)
                    }
                }
            }
        }
    }
    .await;

    endpoint.close().await;
    outcome
}

fn collect_direct_addrs(endpoint: &Endpoint, explicit_bind: bool) -> Vec<SocketAddr> {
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

async fn send_rejection(
    send: &mut iroh::endpoint::SendStream,
    conn: &iroh::endpoint::Connection,
    reason: &str,
    close_reason: &[u8],
) {
    let _ = tokio::time::timeout(
        ENROLL_STEP_TIMEOUT,
        write_framed_json(
            send,
            &EnrollResponse::Rejected {
                reason: reason.to_owned(),
            },
        ),
    )
    .await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
    conn.close(CODE_ENROLL_ERROR.into(), close_reason);
}

async fn write_framed_json<T: Serialize>(
    send: &mut iroh::endpoint::SendStream,
    value: &T,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(value).context("failed to serialize enrollment message")?;
    let len = u32::try_from(bytes.len()).context("enrollment message too large")?;
    let mut framed = Vec::with_capacity(4 + bytes.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&bytes);
    send.write_all(&framed)
        .await
        .context("failed to write enrollment frame")?;
    Ok(())
}

async fn read_framed_json<T: for<'de> Deserialize<'de>>(
    recv: &mut iroh::endpoint::RecvStream,
    max_bytes: usize,
) -> anyhow::Result<T> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .context("failed to read enrollment frame length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        len > 0 && len <= max_bytes,
        "enrollment frame length {len} outside allowed range 1..={max_bytes}"
    );
    // Read incrementally in bounded chunks so an untrusted length prefix cannot force
    // a single large upfront allocation before bytes actually arrive.
    let mut buf = Vec::with_capacity(len.min(READ_CHUNK_BYTES));
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    while buf.len() < len {
        let want = (len - buf.len()).min(READ_CHUNK_BYTES);
        let target = chunk
            .get_mut(..want)
            .ok_or_else(|| anyhow!("invalid chunk size"))?;
        recv.read_exact(target)
            .await
            .context("failed to read enrollment frame body")?;
        buf.extend_from_slice(target);
    }
    serde_json::from_slice(&buf).context("failed to parse enrollment JSON")
}
