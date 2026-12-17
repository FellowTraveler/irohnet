//! Length-prefixed JSON wire framing and direct-address collection for live enrollment.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::{Context as _, anyhow, ensure};
use iroh::{Endpoint, EndpointId, PublicKey, RelayUrl};
use serde::{Deserialize, Serialize};

use crate::bundle::{MAX_BUNDLE_BYTES, SignedBundle};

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

/// Configuration for creating a one-time [`super::InviteServer`].
#[derive(Clone)]
pub struct InviteServerConfig {
    pub admin_pubkey: PublicKey,
    pub network_name: String,
    pub suggested_name: Option<String>,
    pub relay_urls: Vec<RelayUrl>,
    pub relay_auth_token: Option<String>,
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
