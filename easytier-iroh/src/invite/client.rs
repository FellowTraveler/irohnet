//! Joining device QUIC client (`join_with_invite`) for one-time enrollment.

use std::{net::Ipv4Addr, time::Duration};

use anyhow::{Context as _, anyhow, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey, TransportAddr,
    address_lookup::MemoryLookup, endpoint::presets,
};

use crate::{
    ENROLL_ALPN,
    admission::{CODE_PQ_REQUIRED, is_pq_hybrid_handshake},
    bundle::{SignedBundle, validate_device_name},
    dns::validate_dns_tld,
    hex,
};

use super::{
    provisioning::{now_unix_secs, sanitize_device_name},
    token::InviteToken,
    wire::{
        CODE_ENROLL_ERROR, CODE_ENROLL_OK, ENROLL_HANDSHAKE_TIMEOUT, ENROLL_STEP_TIMEOUT,
        EnrollRequest, EnrollResponse, MAX_ENROLL_RESP_BYTES, compute_psk_proof, read_framed_json,
        write_framed_json,
    },
};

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
    join_with_invite_psk(invite, device_secret, hostname, None).await
}

/// Like [`join_with_invite`], attaching an out-of-band HMAC-SHA256 PSK proof
/// when `psk` is provided (for unattended / batch auto-approval).
pub async fn join_with_invite_psk(
    invite: &InviteToken,
    device_secret: SecretKey,
    hostname: &str,
    psk: Option<&str>,
) -> anyhow::Result<JoinOutcome> {
    let now = now_unix_secs();
    ensure!(
        !invite.is_expired_at(now),
        "invite link has expired; ask the admin to generate a fresh invite"
    );
    let trimmed = hostname.trim().to_ascii_lowercase();
    let clean_hostname = if validate_device_name(&trimmed).is_ok() {
        trimmed
    } else {
        sanitize_device_name(hostname)?
    };
    let local_id = device_secret.public();

    let relay_mode = if invite.relay_urls.is_empty() {
        RelayMode::Disabled
    } else {
        let mut map = RelayMap::from_iter(invite.relay_urls.clone());
        if let Some(ref tok) = invite.relay_auth_token {
            map = map.with_auth_token(tok.clone());
        }
        RelayMode::Custom(map)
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
        if !is_pq_hybrid_handshake(&conn) {
            conn.close(CODE_PQ_REQUIRED, b"post-quantum key exchange required");
            bail!("inviter did not negotiate X25519MLKEM768 post-quantum key exchange");
        }

        let (mut send, mut recv) = tokio::time::timeout(ENROLL_STEP_TIMEOUT, conn.open_bi())
            .await
            .context("timed out opening enrollment stream")?
            .context("failed to open enrollment stream")?;

        let psk_proof_hex = match psk {
            Some(secret_psk) => {
                let proof = compute_psk_proof(secret_psk, invite.inviter, local_id, &invite.secret)?;
                Some(hex::encode(&proof))
            }
            None => None,
        };
        let req = EnrollRequest {
            token_hex: hex::encode(&invite.secret),
            hostname: clean_hostname,
            psk_proof_hex,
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
                let clean = super::guard::sanitize_remote_text(&reason, 256);
                bail!("inviter rejected enrollment: {clean}");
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
