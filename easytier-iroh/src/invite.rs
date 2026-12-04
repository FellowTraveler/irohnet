//! One-time invite link & QR code device enrollment (`irohnet invite` / `irohnet join`).
//!
//! Security model:
//! - The offline admin signing key (`admin.key`) NEVER leaves the admin's machine and is
//!   NEVER placed inside an invite URI or QR code.
//! - Each invite spawns a fresh ephemeral [`iroh::Endpoint`] listening on [`ENROLL_ALPN`]
//!   with a 128-bit random one-time token and an explicit expiration timestamp.
//! - The joining device dials the inviter using its persistent `device.key`, so QUIC TLS 1.3
//!   cryptographically proves ownership of the joining device's [`EndpointId`].
//! - After admin approval, the inviter appends the device to the bundle, bumps `serial`,
//!   signs the bundle with `admin.key`, and sends the signed bundle back over the encrypted
//!   QUIC stream.
//! - The joiner independently verifies the signed bundle against `invite.admin_pubkey` and
//!   confirms its own [`EndpointId`] is enrolled before persisting anything to disk.

use std::{
    collections::BTreeSet,
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
    address_lookup::MemoryLookup,
    endpoint::{QuicTransportConfig, VarInt, presets},
};
use qrcodegen::{QrCode, QrCodeEcc};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::{
    ENROLL_ALPN,
    bundle::{BundlePayload, MAX_BUNDLE_BYTES, SignedBundle},
    dns::validate_dns_tld,
};

/// Prefix for copyable / QR-encoded irohnet invite links.
pub const INVITE_URI_PREFIX: &str = "irohnet://invite/";

/// Binary format version for encoded invite payloads.
const INVITE_FORMAT_VERSION: u8 = 1;

/// Maximum serialized invite binary size accepted during decoding.
const MAX_INVITE_BYTES: usize = 2048;

/// Maximum serialized join request size over `ENROLL_ALPN`.
const MAX_ENROLL_REQ_BYTES: usize = 4 * 1024;

/// Maximum serialized join response size over `ENROLL_ALPN` (accounts for worst-case
/// JSON string escaping of a full `MAX_BUNDLE_BYTES` TOML bundle).
const MAX_ENROLL_RESP_BYTES: usize = MAX_BUNDLE_BYTES * 2 + 8 * 1024;

/// Maximum per-step I/O or handshake timeout during an enrollment attempt.
const ENROLL_STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum failed auth attempts before an invite session aborts.
const MAX_FAILED_ATTEMPTS: usize = 5;

/// Default invite expiration window (10 minutes).
pub const DEFAULT_INVITE_TTL_SECS: u64 = 600;

/// Compact invite token encoded into `irohnet://invite/<base64url>` links and QR codes.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteToken {
    /// Ephemeral iroh endpoint ID listening for this single enrollment session.
    pub inviter: EndpointId,
    /// Admin Ed25519 public key pinned into the joining device's `node.toml`.
    pub admin_pubkey: PublicKey,
    /// 128-bit one-time secret proving possession of the invite link / QR code.
    pub secret: [u8; 16],
    /// Unix epoch timestamp (seconds) after which this invite is rejected.
    pub expires_at: u64,
    /// Relay URLs used to reach `inviter` through NAT / Wi-Fi client isolation.
    pub relay_urls: Vec<RelayUrl>,
    /// Optional direct socket addresses (used when `relay_urls` is empty or for LAN fast-path).
    pub direct_addrs: Vec<SocketAddr>,
    /// Mesh network name (display only).
    pub network_name: String,
    /// Optional suggested device name pre-chosen by the admin.
    pub suggested_name: Option<String>,
}

impl fmt::Debug for InviteToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteToken")
            .field("inviter", &self.inviter)
            .field("admin_pubkey", &self.admin_pubkey)
            .field("secret", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("relay_urls", &self.relay_urls)
            .field("direct_addrs", &self.direct_addrs)
            .field("network_name", &self.network_name)
            .field("suggested_name", &self.suggested_name)
            .finish()
    }
}

impl InviteToken {
    /// Returns `true` if the invite has expired at Unix timestamp `now_unix`.
    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at
    }

    /// Encodes this invite into a compact `irohnet://invite/<base64url>` URI.
    pub fn encode_uri(&self) -> anyhow::Result<String> {
        ensure!(
            self.relay_urls.len() <= u8::MAX as usize,
            "too many relay_urls in invite"
        );
        ensure!(
            self.direct_addrs.len() <= u8::MAX as usize,
            "too many direct_addrs in invite"
        );

        let mut buf = Vec::with_capacity(160);
        buf.push(INVITE_FORMAT_VERSION);
        buf.extend_from_slice(self.inviter.as_bytes());
        buf.extend_from_slice(self.admin_pubkey.as_bytes());
        buf.extend_from_slice(&self.secret);
        buf.extend_from_slice(&self.expires_at.to_be_bytes());

        buf.push(self.relay_urls.len() as u8);
        for url in &self.relay_urls {
            write_len_str(&mut buf, url.as_str())?;
        }

        buf.push(self.direct_addrs.len() as u8);
        for addr in &self.direct_addrs {
            match addr {
                SocketAddr::V4(v4) => {
                    buf.push(4);
                    buf.extend_from_slice(&v4.ip().octets());
                    buf.extend_from_slice(&v4.port().to_be_bytes());
                }
                SocketAddr::V6(v6) => {
                    buf.push(6);
                    buf.extend_from_slice(&v6.ip().octets());
                    buf.extend_from_slice(&v6.port().to_be_bytes());
                }
            }
        }

        write_len_str(&mut buf, &self.network_name)?;
        match &self.suggested_name {
            Some(name) => write_len_str(&mut buf, name)?,
            None => buf.extend_from_slice(&0u16.to_be_bytes()),
        }

        ensure!(
            buf.len() <= MAX_INVITE_BYTES,
            "encoded invite payload exceeds {MAX_INVITE_BYTES} bytes"
        );

        Ok(format!(
            "{INVITE_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(buf)
        ))
    }

    /// Decodes an `irohnet://invite/<base64url>` URI strictly.
    pub fn decode_uri(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        let encoded = trimmed
            .strip_prefix(INVITE_URI_PREFIX)
            .ok_or_else(|| anyhow!("invalid invite link: expected prefix {INVITE_URI_PREFIX:?}"))?;
        ensure!(!encoded.is_empty(), "empty invite payload");
        ensure!(
            encoded.len() <= MAX_INVITE_BYTES.div_ceil(3) * 4,
            "invite link exceeds maximum allowed length"
        );

        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("invalid base64url in invite link")?;
        ensure!(
            bytes.len() <= MAX_INVITE_BYTES,
            "invite payload exceeds {MAX_INVITE_BYTES} bytes"
        );

        let mut cur = ByteCursor::new(&bytes);
        let version = cur.read_u8()?;
        ensure!(
            version == INVITE_FORMAT_VERSION,
            "unsupported invite version {version} (expected {INVITE_FORMAT_VERSION})"
        );

        let inviter = EndpointId::from_bytes(&cur.read_exact::<32>()?)
            .context("invalid inviter endpoint ID in invite")?;
        let admin_pubkey = PublicKey::from_bytes(&cur.read_exact::<32>()?)
            .context("invalid admin public key in invite")?;
        let secret = cur.read_exact::<16>()?;
        let expires_at = u64::from_be_bytes(cur.read_exact::<8>()?);

        let relay_count = cur.read_u8()? as usize;
        let mut relay_urls = Vec::with_capacity(relay_count);
        for _ in 0..relay_count {
            let s = cur.read_len_str()?;
            let url: RelayUrl = s
                .parse()
                .with_context(|| format!("invalid relay URL {s:?} in invite"))?;
            relay_urls.push(url);
        }

        let addr_count = cur.read_u8()? as usize;
        let mut direct_addrs = Vec::with_capacity(addr_count);
        for _ in 0..addr_count {
            match cur.read_u8()? {
                4 => {
                    let ip = Ipv4Addr::from(cur.read_exact::<4>()?);
                    let port = u16::from_be_bytes(cur.read_exact::<2>()?);
                    direct_addrs.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
                6 => {
                    let ip = Ipv6Addr::from(cur.read_exact::<16>()?);
                    let port = u16::from_be_bytes(cur.read_exact::<2>()?);
                    direct_addrs.push(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
                }
                tag => bail!("invalid address family tag {tag} in invite"),
            }
        }

        let network_name = cur.read_len_str()?;
        let suggested_raw = cur.read_len_str()?;
        let suggested_name = if suggested_raw.is_empty() {
            None
        } else {
            Some(suggested_raw)
        };

        ensure!(
            cur.remaining() == 0,
            "unexpected trailing bytes ({}) in invite payload",
            cur.remaining()
        );

        Ok(Self {
            inviter,
            admin_pubkey,
            secret,
            expires_at,
            relay_urls,
            direct_addrs,
            network_name,
            suggested_name,
        })
    }

    /// Renders this invite's URI as a compact Unicode half-block QR code for terminal display.
    ///
    /// By default (`invert = false`), dark modules use foreground block characters (`█`/`▀`/`▄`)
    /// and light modules use spaces (` `), which scans directly on light-background terminals.
    /// Pass `invert = true` on dark-background terminals so the quiet zone and light modules
    /// render with foreground white/light blocks.
    pub fn render_qr_terminal(&self, invert: bool) -> anyhow::Result<String> {
        let uri = self.encode_uri()?;
        render_qr_unicode(&uri, invert)
    }
}

/// Renders an arbitrary string as a Unicode half-block QR code with a 2-module quiet zone.
pub fn render_qr_unicode(text: &str, invert: bool) -> anyhow::Result<String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Low)
        .map_err(|e| anyhow!("failed to encode QR code: {e:?}"))?;
    let size = qr.size();
    let border: i32 = 2;
    let total = size + border * 2;

    let is_filled = |x: i32, y: i32| -> bool {
        let dark = qr.get_module(x - border, y - border);
        if invert { !dark } else { dark }
    };

    let mut out = String::new();
    let mut y = 0;
    while y < total {
        for x in 0..total {
            let top = is_filled(x, y);
            let bottom = if y + 1 < total {
                is_filled(x, y + 1)
            } else {
                invert
            };
            let ch = match (top, bottom) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

/// Picks the first unused host IPv4 address inside `payload.subnet`.
pub fn next_available_ipv4(payload: &BundlePayload) -> anyhow::Result<Ipv4Addr> {
    let used: BTreeSet<u32> = payload.devices.iter().map(|d| u32::from(d.ipv4)).collect();
    let first = u32::from(payload.subnet.first_address()).saturating_add(1);
    let last = u32::from(payload.subnet.last_address()).saturating_sub(1);
    for ip_u32 in first..=last {
        if !used.contains(&ip_u32) {
            return Ok(Ipv4Addr::from(ip_u32));
        }
    }
    bail!(
        "no free host IPv4 addresses remaining in subnet {}",
        payload.subnet
    );
}

/// Sanitizes an OS hostname or user-supplied name into a valid mesh DNS label.
pub fn sanitize_device_name(raw: &str) -> anyhow::Result<String> {
    let base = raw.trim().split('.').next().unwrap_or("").trim();
    let mut out = String::with_capacity(base.len().min(63));
    let mut last_dash = false;
    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() == 63 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    ensure!(
        !out.is_empty(),
        "could not derive a valid mesh device name from {raw:?}; pass --name explicitly"
    );
    Ok(out)
}

#[derive(Serialize)]
struct GeneratedNodeToml {
    key_path: String,
    admin_pubkey: String,
    bundle_path: String,
    status_socket_path: String,
    require_relay_v3: bool,
    exclude_cidrs: Vec<&'static str>,
    dns_listen_addr: &'static str,
    dns_tld: String,
    accept_routes: bool,
}

/// Generates a clean, properly TOML-escaped `node.toml` configuration for a newly enrolled device.
pub fn generate_node_toml(
    admin_pubkey: PublicKey,
    key_path: &Path,
    bundle_path: &Path,
    status_socket_path: &Path,
    dns_tld: &str,
    require_relay_v3: bool,
) -> String {
    let doc = GeneratedNodeToml {
        key_path: key_path.display().to_string(),
        admin_pubkey: admin_pubkey.to_string(),
        bundle_path: bundle_path.display().to_string(),
        status_socket_path: status_socket_path.display().to_string(),
        require_relay_v3,
        exclude_cidrs: vec!["100.64.0.0/10", "fd7a:115c:a1e0::/48"],
        dns_listen_addr: "127.0.0.1:10053",
        dns_tld: dns_tld.to_owned(),
        accept_routes: true,
    };
    let body = toml::to_string_pretty(&doc).expect("GeneratedNodeToml serialization is infallible");
    format!("# Generated by `irohnet join`\n{body}")
}

/// Returns the current Unix epoch timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Wire request sent by the joiner over `ENROLL_ALPN`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    token_hex: String,
    hostname: String,
}

/// Wire response returned by the inviter over `ENROLL_ALPN`.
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

/// Metadata presented to the inviter's approval callback when a valid joiner connects.
#[derive(Debug, Clone)]
pub struct PendingJoin {
    /// Cryptographically authenticated Ed25519 endpoint ID of the joining device.
    pub endpoint_id: EndpointId,
    /// Sanitized hostname requested by the joining device.
    pub requested_hostname: String,
}

/// Decision returned by the inviter's approval callback.
#[derive(Debug, Clone)]
pub enum ApprovalDecision {
    /// Approve and return the newly signed bundle + assigned identity.
    Approve {
        signed_bundle: Box<SignedBundle>,
        assigned_name: String,
        assigned_ipv4: Ipv4Addr,
        dns_tld: String,
    },
    /// Reject the join request with a human-readable reason.
    Reject { reason: String },
}

/// Result returned to the inviter after a device is successfully enrolled.
#[derive(Debug, Clone)]
pub struct EnrolledDevice {
    pub endpoint_id: EndpointId,
    pub name: String,
    pub ipv4: Ipv4Addr,
    pub serial: u64,
}

/// Result returned to the joiner after receiving and verifying its signed bundle.
#[derive(Debug, Clone)]
pub struct JoinOutcome {
    pub signed_bundle: SignedBundle,
    pub assigned_name: String,
    pub assigned_ipv4: Ipv4Addr,
    pub dns_tld: String,
}

/// Configuration for starting a one-time [`InviteServer`].
#[derive(Debug, Clone)]
pub struct InviteServerConfig {
    pub admin_pubkey: PublicKey,
    pub network_name: String,
    pub suggested_name: Option<String>,
    pub relay_urls: Vec<RelayUrl>,
    /// Optional explicit direct addresses advertised in the invite URI (e.g. LAN IPs
    /// when `relay_urls` is empty, or loopback addresses in tests).
    pub direct_addrs: Vec<SocketAddr>,
    /// Optional fixed bind address for the ephemeral inviter endpoint (mainly for tests).
    pub bind_addr: Option<SocketAddr>,
    pub ttl: Duration,
}

/// Ephemeral iroh endpoint hosting a single-use device enrollment session.
pub struct InviteServer {
    endpoint: Endpoint,
    invite: InviteToken,
}

impl InviteServer {
    /// Binds a fresh ephemeral iroh endpoint and generates its one-time [`InviteToken`].
    pub async fn bind(config: InviteServerConfig) -> anyhow::Result<Self> {
        let ephemeral_key = SecretKey::generate();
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
            .secret_key(ephemeral_key)
            .relay_mode(relay_mode)
            .transport_config(transport_config)
            .alpns(vec![ENROLL_ALPN.to_vec()]);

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

        if !config.relay_urls.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(10), endpoint.online()).await;
        }

        let mut direct_addrs = config.direct_addrs;
        if config.relay_urls.is_empty() && direct_addrs.is_empty() {
            direct_addrs = endpoint
                .bound_sockets()
                .into_iter()
                .filter(|a| !a.ip().is_unspecified())
                .collect();
        }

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

        Ok(Self { endpoint, invite })
    }

    /// Returns the generated one-time [`InviteToken`].
    pub fn invite(&self) -> &InviteToken {
        &self.invite
    }

    /// Returns the bound local sockets of the ephemeral inviter endpoint.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Waits for a valid joining device until the invite expires or one device is processed.
    ///
    /// Invalid tokens or stalled probes are rejected without consuming the invite (up to
    /// [`MAX_FAILED_ATTEMPTS`]).
    pub async fn accept_one<F>(self, mut approve_fn: F) -> anyhow::Result<EnrolledDevice>
    where
        F: FnMut(&PendingJoin) -> anyhow::Result<ApprovalDecision>,
    {
        self.accept_one_async(move |pending| {
            let res = approve_fn(&pending);
            async move { res }
        })
        .await
    }

    /// Async variant of [`Self::accept_one`] so interactive confirmation prompts stay
    /// cancellation-safe (e.g., responsive to `Ctrl-C`).
    pub async fn accept_one_async<F, Fut>(self, mut approve_fn: F) -> anyhow::Result<EnrolledDevice>
    where
        F: FnMut(PendingJoin) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<ApprovalDecision>>,
    {
        let expected_secret = self.invite.secret;
        let expires_at = self.invite.expires_at;
        let mut failed_attempts = 0usize;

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

            let step_timeout =
                Duration::from_secs(expires_at.saturating_sub(now_unix_secs()).max(1))
                    .min(ENROLL_STEP_TIMEOUT);

            let conn = match tokio::time::timeout(step_timeout, incoming).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "ignoring failed incoming invite handshake");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} failed handshake attempts"
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    tracing::debug!("timed out incoming invite handshake");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} stalled attempts"
                        ));
                    }
                    continue;
                }
            };

            let remote_id = conn.remote_id();
            let (mut send, mut recv) = match tokio::time::timeout(step_timeout, conn.accept_bi())
                .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    tracing::debug!(peer = %remote_id, error = %err, "failed to accept enroll stream");
                    conn.close(1u32.into(), b"stream error");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} invalid enrollment attempts"
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    tracing::debug!(peer = %remote_id, "timed out waiting for enroll stream");
                    conn.close(1u32.into(), b"stream timeout");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} stalled attempts"
                        ));
                    }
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
                    tracing::warn!(peer = %remote_id, error = %err, "malformed enroll request");
                    let _ = tokio::time::timeout(
                        ENROLL_STEP_TIMEOUT,
                        write_framed_json(
                            &mut send,
                            &EnrollResponse::Rejected {
                                reason: "malformed enrollment request".to_owned(),
                            },
                        ),
                    )
                    .await;
                    let _ = send.finish();
                    conn.close(1u32.into(), b"malformed request");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} invalid enrollment attempts"
                        ));
                    }
                    continue;
                }
                Err(_) => {
                    tracing::warn!(peer = %remote_id, "timed out reading enroll request");
                    conn.close(1u32.into(), b"read timeout");
                    failed_attempts += 1;
                    if failed_attempts >= MAX_FAILED_ATTEMPTS {
                        break Err(anyhow!(
                            "aborting invite after {MAX_FAILED_ATTEMPTS} stalled attempts"
                        ));
                    }
                    continue;
                }
            };

            let token_valid = decode_hex_16(&req.token_hex)
                .map(|offered| bool::from(offered.ct_eq(&expected_secret)))
                .unwrap_or(false);

            if !token_valid {
                tracing::warn!(peer = %remote_id, "rejected enroll request with invalid token");
                let _ = tokio::time::timeout(
                    ENROLL_STEP_TIMEOUT,
                    write_framed_json(
                        &mut send,
                        &EnrollResponse::Rejected {
                            reason: "invalid invite token".to_owned(),
                        },
                    ),
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                conn.close(1u32.into(), b"invalid token");
                failed_attempts += 1;
                if failed_attempts >= MAX_FAILED_ATTEMPTS {
                    break Err(anyhow!(
                        "aborting invite after {MAX_FAILED_ATTEMPTS} invalid token attempts"
                    ));
                }
                continue;
            }

            if now_unix_secs() >= expires_at {
                let _ = tokio::time::timeout(
                    ENROLL_STEP_TIMEOUT,
                    write_framed_json(
                        &mut send,
                        &EnrollResponse::Rejected {
                            reason: "invite has expired".to_owned(),
                        },
                    ),
                )
                .await;
                let _ = send.finish();
                let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                conn.close(1u32.into(), b"expired");
                break Err(anyhow!("invite expired"));
            }

            let pending = PendingJoin {
                endpoint_id: remote_id,
                requested_hostname: req.hostname,
            };

            match approve_fn(pending).await? {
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
                    let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
                    break Ok(EnrolledDevice {
                        endpoint_id: remote_id,
                        name: assigned_name,
                        ipv4: assigned_ipv4,
                        serial: signed_bundle.serial(),
                    });
                }
                ApprovalDecision::Reject { reason } => {
                    let _ = tokio::time::timeout(
                        ENROLL_STEP_TIMEOUT,
                        write_framed_json(
                            &mut send,
                            &EnrollResponse::Rejected {
                                reason: reason.clone(),
                            },
                        ),
                    )
                    .await;
                    let _ = send.finish();
                    let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
                    conn.close(1u32.into(), b"rejected");
                    break Err(anyhow!("enrollment rejected: {reason}"));
                }
            }
        };

        self.endpoint.close().await;
        result
    }
}

/// Connects to an active [`InviteServer`] using `device_secret`, proves possession of
/// `device_secret.public()` via QUIC TLS, and verifies the returned signed bundle against
/// `invite.admin_pubkey`.
pub async fn join_with_invite(
    invite: &InviteToken,
    device_secret: SecretKey,
    hostname: &str,
) -> anyhow::Result<JoinOutcome> {
    let now = now_unix_secs();
    ensure!(
        !invite.is_expired_at(now),
        "invite link has expired (ask the admin for a fresh `irohnet invite`)"
    );

    let local_id = device_secret.public();
    let clean_hostname = sanitize_device_name(hostname)?;

    let relay_mode = if invite.relay_urls.is_empty() {
        RelayMode::Disabled
    } else {
        RelayMode::Custom(RelayMap::from_iter(invite.relay_urls.clone()))
    };

    let lookup = MemoryLookup::new();
    let mut transport_addrs =
        Vec::with_capacity(invite.relay_urls.len() + invite.direct_addrs.len());
    for relay in &invite.relay_urls {
        transport_addrs.push(TransportAddr::Relay(relay.clone()));
    }
    for sock in &invite.direct_addrs {
        transport_addrs.push(TransportAddr::Ip(*sock));
    }
    lookup.add_endpoint_info(EndpointAddr::from_parts(invite.inviter, transport_addrs));

    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(device_secret)
        .relay_mode(relay_mode)
        .address_lookup(lookup)
        .bind()
        .await
        .context("failed to bind local iroh endpoint for join")?;

    let outcome = async {
        if !invite.relay_urls.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(10), endpoint.online()).await;
        }

        let conn = tokio::time::timeout(
            Duration::from_secs(30),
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
            token_hex: encode_hex(&invite.secret),
            hostname: clean_hostname,
        };
        tokio::time::timeout(ENROLL_STEP_TIMEOUT, write_framed_json(&mut send, &req))
            .await
            .context("timed out sending enrollment request")??;
        send.finish().context("failed to finish enroll request")?;

        let resp: EnrollResponse =
            tokio::time::timeout(Duration::from_secs(300), read_framed_json(&mut recv, MAX_ENROLL_RESP_BYTES))
                .await
                .context("timed out waiting for admin approval")?
                .context("failed to read enrollment response")?;

        conn.close(0u32.into(), b"enroll-done");

        match resp {
            EnrollResponse::Rejected { reason } => {
                bail!("inviter rejected enrollment: {reason}");
            }
            EnrollResponse::Approved {
                bundle_signed,
                assigned_name,
                assigned_ipv4,
                dns_tld,
            } => {
                validate_dns_tld(&dns_tld).context("inviter returned invalid dns_tld")?;
                let verified = SignedBundle::verify_bytes(
                    bundle_signed.as_bytes(),
                    &invite.admin_pubkey,
                )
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
            }
        }
    }
    .await;

    endpoint.close().await;
    outcome
}

async fn write_framed_json<T: Serialize>(
    send: &mut iroh::endpoint::SendStream,
    value: &T,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(value).context("failed to serialize enrollment message")?;
    let len = u32::try_from(bytes.len()).context("enrollment message too large")?;
    send.write_all(&len.to_be_bytes())
        .await
        .context("failed to write enrollment frame length")?;
    send.write_all(&bytes)
        .await
        .context("failed to write enrollment frame body")?;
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
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .context("failed to read enrollment frame body")?;
    serde_json::from_slice(&buf).context("failed to parse enrollment JSON")
}

fn write_len_str(buf: &mut Vec<u8>, s: &str) -> anyhow::Result<()> {
    let len = u16::try_from(s.len()).context("string too long for invite payload")?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_16(raw: &str) -> Option<[u8; 16]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> anyhow::Result<u8> {
        ensure!(self.remaining() >= 1, "truncated invite payload");
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_exact<const N: usize>(&mut self) -> anyhow::Result<[u8; N]> {
        ensure!(self.remaining() >= N, "truncated invite payload");
        let mut out = [0u8; N];
        out.copy_from_slice(&self.data[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    fn read_len_str(&mut self) -> anyhow::Result<String> {
        let len = u16::from_be_bytes(self.read_exact::<2>()?) as usize;
        ensure!(
            self.remaining() >= len,
            "truncated string in invite payload"
        );
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        let s = std::str::from_utf8(slice).context("invalid UTF-8 in invite payload")?;
        Ok(s.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{BundleDevice, PolicySpec};

    fn sample_payload() -> BundlePayload {
        BundlePayload {
            version: 1,
            serial: 3,
            network_name: "irohnet".to_owned(),
            subnet: "10.77.0.0/16".parse().unwrap(),
            relay_urls: vec!["https://use1-1.relay.n0.iroh.link.".parse().unwrap()],
            devices: vec![
                BundleDevice {
                    name: "mac-arm".to_owned(),
                    endpoint_id: SecretKey::generate().public(),
                    ipv4: Ipv4Addr::new(10, 77, 0, 1),
                    tags: vec!["workstations".to_owned()],
                    direct_addrs: vec![],
                    advertise_routes: vec![],
                    exit_node: false,
                },
                BundleDevice {
                    name: "mac-intel".to_owned(),
                    endpoint_id: SecretKey::generate().public(),
                    ipv4: Ipv4Addr::new(10, 77, 0, 2),
                    tags: vec!["workstations".to_owned()],
                    direct_addrs: vec![],
                    advertise_routes: vec![],
                    exit_node: false,
                },
            ],
            policy: PolicySpec::default(),
        }
    }

    #[test]
    fn invite_uri_round_trips_relays_and_direct_addrs() {
        let token = InviteToken {
            inviter: SecretKey::generate().public(),
            admin_pubkey: SecretKey::generate().public(),
            secret: [0xAB; 16],
            expires_at: 1_900_000_000,
            relay_urls: vec!["https://use1-1.relay.n0.iroh.link.".parse().unwrap()],
            direct_addrs: vec![
                "192.168.87.41:41642".parse().unwrap(),
                "[::1]:41642".parse().unwrap(),
            ],
            network_name: "irohnet".to_owned(),
            suggested_name: Some("macbook-air".to_owned()),
        };

        let uri = token.encode_uri().unwrap();
        assert!(uri.starts_with(INVITE_URI_PREFIX));
        let decoded = InviteToken::decode_uri(&uri).unwrap();
        assert_eq!(decoded, token);

        let qr_light = token.render_qr_terminal(false).unwrap();
        let qr_dark = token.render_qr_terminal(true).unwrap();
        assert!(qr_light.contains('█') || qr_light.contains('▀') || qr_light.contains('▄'));
        assert!(qr_dark.lines().count() >= 15);
    }

    #[test]
    fn invite_decode_rejects_bad_prefix_and_trailing_bytes() {
        assert!(InviteToken::decode_uri("https://example.com/invite").is_err());
        assert!(InviteToken::decode_uri("irohnet://invite/").is_err());

        let token = InviteToken {
            inviter: SecretKey::generate().public(),
            admin_pubkey: SecretKey::generate().public(),
            secret: [1u8; 16],
            expires_at: 100,
            relay_urls: vec![],
            direct_addrs: vec![],
            network_name: "net".to_owned(),
            suggested_name: None,
        };
        let uri = token.encode_uri().unwrap();
        let mut raw = URL_SAFE_NO_PAD
            .decode(uri.strip_prefix(INVITE_URI_PREFIX).unwrap())
            .unwrap();
        raw.push(0xff);
        let tampered = format!("{INVITE_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
        assert!(InviteToken::decode_uri(&tampered).is_err());
    }

    #[test]
    fn next_available_ipv4_skips_used_and_handles_full_subnet() {
        let mut payload = sample_payload();
        assert_eq!(
            next_available_ipv4(&payload).unwrap(),
            Ipv4Addr::new(10, 77, 0, 3)
        );

        // /30 has only 2 host addresses (.1 and .2).
        payload.subnet = "10.77.0.0/30".parse().unwrap();
        assert!(next_available_ipv4(&payload).is_err());
    }

    #[test]
    fn sanitize_device_name_normalizes_macos_hostnames() {
        assert_eq!(
            sanitize_device_name("Chris's MacBook-Air.local").unwrap(),
            "chris-s-macbook-air"
        );
        assert_eq!(sanitize_device_name("mac-mini.lan").unwrap(), "mac-mini");
        assert!(sanitize_device_name("...").is_err());
    }

    #[test]
    fn debug_redacts_invite_secret() {
        let token = InviteToken {
            inviter: SecretKey::generate().public(),
            admin_pubkey: SecretKey::generate().public(),
            secret: [0xDE; 16],
            expires_at: 100,
            relay_urls: vec![],
            direct_addrs: vec![],
            network_name: "irohnet".to_owned(),
            suggested_name: None,
        };
        let dbg = format!("{token:?}");
        assert!(dbg.contains("secret: \"<redacted>\""));
        assert!(!dbg.contains("222, 222"));
        assert!(!dbg.contains("dededede"));
    }
}
