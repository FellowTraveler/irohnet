//! Length-prefixed JSON wire framing and direct-address collection for live enrollment.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context as _, anyhow, bail, ensure};
use hmac::{Hmac, Mac as _};
use iroh::{Endpoint, EndpointId, PublicKey, RelayUrl};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::{
    bundle::{MAX_BUNDLE_BYTES, SignedBundle},
    dns::validate_dns_tld,
    hex,
};

type HmacSha256 = Hmac<Sha256>;

const PSK_PROOF_DOMAIN: &[u8] = b"irohnet-invite-psk-v1";

/// Computes a domain-separated HMAC-SHA256 proof binding an out-of-band PSK to
/// `(inviter, joiner, invite_secret)` so the raw PSK is never sent on the wire
/// and proofs cannot be replayed by another device or against another invite.
pub fn compute_psk_proof(
    psk: &str,
    inviter: EndpointId,
    joiner: EndpointId,
    secret: &[u8; 16],
) -> anyhow::Result<[u8; 32]> {
    ensure!(!psk.is_empty(), "invite PSK must not be empty");
    let mut mac = HmacSha256::new_from_slice(psk.as_bytes())
        .map_err(|_| anyhow!("failed to initialize HMAC-SHA256 for invite PSK"))?;
    mac.update(PSK_PROOF_DOMAIN);
    mac.update(inviter.as_bytes());
    mac.update(joiner.as_bytes());
    mac.update(secret);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Verifies a hex-encoded 32-byte PSK proof in constant time.
pub fn verify_psk_proof(
    expected_psk: &str,
    inviter: EndpointId,
    joiner: EndpointId,
    secret: &[u8; 16],
    offered_hex: &str,
) -> bool {
    let Ok(expected) = compute_psk_proof(expected_psk, inviter, joiner, secret) else {
        return false;
    };
    hex::decode_fixed::<32>(offered_hex)
        .map(|offered| bool::from(offered.ct_eq(&expected)))
        .unwrap_or(false)
}

/// Parses a human-friendly timeout string (`30s`, `15m`, `24h`, `7d`, or bare
/// seconds like `600`) into whole seconds.
pub fn parse_timeout_secs(raw: &str) -> anyhow::Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "timeout must not be empty");
    let (digits, mult) = if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3600u64)
    } else if let Some(v) = s.strip_suffix('d') {
        (v, 86_400u64)
    } else {
        (s, 1u64)
    };
    let n: u64 = digits.parse().with_context(|| {
        format!("invalid timeout {raw:?}; use seconds or suffix s/m/h/d (e.g. 30m, 24h)")
    })?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| anyhow!("timeout {raw:?} overflows u64 seconds"))?;
    if secs < 10 {
        bail!("timeout must be at least 10 seconds (got {raw:?})");
    }
    Ok(secs)
}

/// Information presented to the admin when a joining device connects with a valid token.
#[derive(Debug, Clone)]
pub struct PendingJoin {
    pub endpoint_id: EndpointId,
    pub requested_hostname: String,
    /// `true` when the invite required `--psk` and the joiner presented a valid PSK proof.
    pub psk_matched: bool,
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

/// Configuration for creating a one-time [`super::InviteServer`].
#[derive(Clone)]
pub struct InviteServerConfig {
    pub admin_pubkey: PublicKey,
    pub network_name: String,
    pub suggested_name: Option<String>,
    pub relay_urls: Vec<RelayUrl>,
    pub relay_auth_token: Option<String>,
    /// Optional out-of-band pre-shared key required for auto-approval (never
    /// embedded in the invite URI or QR code).
    pub psk: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
    pub bind_addr: Option<SocketAddr>,
    pub ttl: Duration,
}

impl std::fmt::Debug for InviteServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteServerConfig")
            .field("admin_pubkey", &self.admin_pubkey)
            .field("network_name", &self.network_name)
            .field("suggested_name", &self.suggested_name)
            .field("relay_urls", &self.relay_urls)
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field("direct_addrs", &self.direct_addrs)
            .field("bind_addr", &self.bind_addr)
            .field("ttl", &self.ttl)
            .finish()
    }
}

pub(super) const MAX_ENROLL_REQ_BYTES: usize = 4 * 1024;
pub(super) const MAX_ENROLL_RESP_BYTES: usize = MAX_BUNDLE_BYTES * 2 + 8 * 1024;
const READ_CHUNK_BYTES: usize = 16 * 1024;
pub(super) const ENROLL_STEP_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const ENROLL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const MAX_INVALID_TOKEN_ATTEMPTS: usize = 5;
pub(super) const CODE_ENROLL_OK: u32 = 0;
pub(super) const CODE_ENROLL_ERROR: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnrollRequest {
    pub(super) token_hex: String,
    pub(super) hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) psk_proof_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum EnrollResponse {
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

pub(super) async fn send_rejection(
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

pub(super) async fn deliver_approved_bundle(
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
    match close_err {
        iroh::endpoint::ConnectionError::ApplicationClosed(ref frame)
            if frame.error_code == iroh::endpoint::VarInt::from_u32(CODE_ENROLL_OK) => {}
        iroh::endpoint::ConnectionError::ApplicationClosed(ref frame) => {
            bail!(
                "joiner rejected delivered bundle (code {}): {}",
                frame.error_code,
                String::from_utf8_lossy(&frame.reason)
            );
        }
        other => {
            bail!("connection lost before joiner confirmed bundle verification: {other}");
        }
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

pub(super) async fn write_framed_json<T: Serialize>(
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

pub(super) async fn read_framed_json<T: for<'de> Deserialize<'de>>(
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

/// Validates constant-time token and optional out-of-band PSK proof on an
/// incoming enrollment request. Returns `Ok(psk_matched)` or `Err((msg, tag))`.
pub(super) fn verify_enroll_auth(
    req: &EnrollRequest,
    expected_secret: &[u8; 16],
    expected_psk: Option<&str>,
    inviter_id: EndpointId,
    remote_id: EndpointId,
) -> Result<bool, (&'static str, &'static [u8])> {
    use subtle::ConstantTimeEq as _;

    let token_valid = crate::hex::decode_fixed::<16>(&req.token_hex)
        .map(|offered| bool::from(offered.ct_eq(expected_secret)))
        .unwrap_or(false);
    if !token_valid {
        return Err(("invalid invite token", b"invalid token"));
    }
    let Some(psk) = expected_psk else {
        return Ok(false);
    };
    let ok = req.psk_proof_hex.as_deref().is_some_and(|offered| {
        verify_psk_proof(psk, inviter_id, remote_id, expected_secret, offered)
    });
    if !ok {
        return Err(("invalid or missing invite PSK", b"invalid psk"));
    }
    Ok(true)
}
