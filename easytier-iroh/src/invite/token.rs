//! Binary `irohnet://invite/<base64url>` token codec and Unicode terminal QR renderer.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use anyhow::{Context as _, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{EndpointId, PublicKey, RelayUrl};
use qrcodegen::{QrCode, QrCodeEcc};

use crate::endpoint::validate_relay_auth_token;

/// Prefix for copyable / QR-encoded irohnet invite links.
pub const INVITE_URI_PREFIX: &str = "irohnet://invite/";

const INVITE_FORMAT_V1: u8 = 1;
const INVITE_FORMAT_V2: u8 = 2;
const MAX_INVITE_BYTES: usize = 2048;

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
    /// Optional direct socket addresses (used for LAN fast-path & relay-less invites).
    pub direct_addrs: Vec<SocketAddr>,
    /// Mesh network name (display only).
    pub network_name: String,
    /// Optional suggested device name pre-chosen by the admin.
    pub suggested_name: Option<String>,
    /// Optional relay bearer token (`access.shared_token` on `iroh-relay`).
    pub relay_auth_token: Option<String>,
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
            .field(
                "relay_auth_token",
                &self.relay_auth_token.as_ref().map(|_| "<redacted>"),
            )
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

        let version = if self.relay_auth_token.is_some() {
            INVITE_FORMAT_V2
        } else {
            INVITE_FORMAT_V1
        };
        if let Some(ref tok) = self.relay_auth_token {
            validate_relay_auth_token(tok)?;
        }

        let mut buf = Vec::with_capacity(160);
        buf.push(version);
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
        if let Some(ref tok) = self.relay_auth_token {
            write_len_str(&mut buf, tok)?;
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

    /// Decodes an `irohnet://invite/<base64url>` URI strictly (tolerating wrapped
    /// whitespace inside the base64url payload copied from chat/email clients).
    pub fn decode_uri(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        let encoded_raw = trimmed
            .strip_prefix(INVITE_URI_PREFIX)
            .ok_or_else(|| anyhow!("invalid invite link: expected prefix {INVITE_URI_PREFIX:?}"))?;
        let max_encoded_len = MAX_INVITE_BYTES.div_ceil(3) * 4;
        let encoded: String = encoded_raw
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .take(max_encoded_len + 1)
            .collect();
        ensure!(!encoded.is_empty(), "empty invite payload");
        ensure!(
            encoded.len() <= max_encoded_len,
            "invite link exceeds maximum allowed length"
        );

        let bytes = URL_SAFE_NO_PAD
            .decode(&encoded)
            .context("invalid base64url in invite link")?;
        ensure!(
            bytes.len() <= MAX_INVITE_BYTES,
            "invite payload exceeds {MAX_INVITE_BYTES} bytes"
        );

        let mut cur = ByteCursor::new(&bytes);
        let version = cur.read_u8()?;
        ensure!(
            version == INVITE_FORMAT_V1 || version == INVITE_FORMAT_V2,
            "unsupported invite version {version} (expected {INVITE_FORMAT_V1} or {INVITE_FORMAT_V2})"
        );

        let inviter = EndpointId::from_bytes(&cur.read_exact::<32>()?)
            .context("invalid inviter endpoint ID in invite")?;
        let admin_pubkey = PublicKey::from_bytes(&cur.read_exact::<32>()?)
            .context("invalid admin public key in invite")?;
        let secret = cur.read_exact::<16>()?;
        let expires_at = u64::from_be_bytes(cur.read_exact::<8>()?);

        let relay_count = usize::from(cur.read_u8()?);
        let mut relay_urls = Vec::with_capacity(relay_count);
        for _ in 0..relay_count {
            let s = cur.read_len_str()?;
            let url: RelayUrl = s
                .parse()
                .with_context(|| format!("invalid relay URL {s:?} in invite"))?;
            relay_urls.push(url);
        }

        let addr_count = usize::from(cur.read_u8()?);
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
        let relay_auth_token = if version == INVITE_FORMAT_V2 {
            let tok = cur.read_len_str()?;
            validate_relay_auth_token(&tok)?;
            Some(tok)
        } else {
            None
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
            relay_auth_token,
        })
    }

    /// Renders this invite's URI as a compact Unicode half-block QR code for terminal display.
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

fn write_len_str(buf: &mut Vec<u8>, s: &str) -> anyhow::Result<()> {
    let len = u16::try_from(s.len()).context("string too long for invite payload")?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

struct ByteCursor<'a> {
    data: &'a [u8],
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn read_u8(&mut self) -> anyhow::Result<u8> {
        let (head, tail) = self
            .data
            .split_first()
            .ok_or_else(|| anyhow!("truncated invite payload"))?;
        self.data = tail;
        Ok(*head)
    }

    fn read_exact<const N: usize>(&mut self) -> anyhow::Result<[u8; N]> {
        let (head, tail) = self
            .data
            .split_at_checked(N)
            .ok_or_else(|| anyhow!("truncated invite payload"))?;
        self.data = tail;
        let mut out = [0u8; N];
        out.copy_from_slice(head);
        Ok(out)
    }

    fn read_len_str(&mut self) -> anyhow::Result<String> {
        let len = usize::from(u16::from_be_bytes(self.read_exact::<2>()?));
        let (slice, tail) = self
            .data
            .split_at_checked(len)
            .ok_or_else(|| anyhow!("truncated string in invite payload"))?;
        self.data = tail;
        let s = std::str::from_utf8(slice).context("invalid UTF-8 in invite payload")?;
        Ok(s.to_owned())
    }
}
