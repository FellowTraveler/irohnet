//! Admin-signed membership and policy bundle with monotonic serial persistence
//! (design decision D10).
//!
//! A signed bundle is a human-readable TOML envelope containing the exact UTF-8
//! payload text and a 64-byte Ed25519 signature computed over
//! `b"irohnet-bundle-v1\0" || payload_bytes`. Verification uses strict Ed25519
//! (`iroh::PublicKey::verify`) against the node's pinned admin public key.

mod dns_spec;
mod policy_spec;

use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
};

use anyhow::{Context as _, ensure};
use cidr::Ipv4Cidr;
use iroh::{EndpointId, PublicKey, RelayUrl, SecretKey, Signature};
use serde::{Deserialize, Serialize};

use self::{
    dns_spec::validate_dns_config,
    policy_spec::{cidrs_overlap, validate_tag_name},
};

pub(crate) use self::dns_spec::name_matches_zone;
pub use self::dns_spec::{
    DEFAULT_DELEGATION_PORT, DnsConfig, DnsDelegationSpec, is_reverse_zone_name,
    resolve_delegation_device,
};
pub(crate) use self::policy_spec::validate_policy_spec;
pub use self::policy_spec::{
    PolicyProto, PolicyProtos, PolicyRuleSpec, PolicySpec, PortRange, validate_device_name,
};
pub use crate::bundle_store::{ApplyOutcome, BundleStore};

/// Supported bundle format version.
pub const BUNDLE_FORMAT_VERSION: u32 = 1;

/// Maximum serialized signed bundle size (256 KiB), enforced before parsing.
pub const MAX_BUNDLE_BYTES: usize = 256 * 1024;

/// Domain separation tag prepended to payload bytes before Ed25519 signing.
const BUNDLE_SIGNING_DOMAIN: &[u8] = b"irohnet-bundle-v1\0";

/// Hex string length of a 64-byte Ed25519 signature.
const SIGNATURE_HEX_LEN: usize = 128;

/// One enrolled device entry in the signed membership list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BundleDevice {
    pub name: String,
    pub endpoint_id: EndpointId,
    pub ipv4: Ipv4Addr,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub direct_addrs: Vec<SocketAddr>,
    /// External IPv4 subnets this device is authorized by the admin to route/proxy (M6).
    #[serde(default)]
    pub advertise_routes: Vec<Ipv4Cidr>,
    /// Whether this device is authorized by the admin to act as a 0.0.0.0/0 exit node (M6).
    #[serde(default)]
    pub exit_node: bool,
}

/// Signed bundle payload carrying both membership and policy (D10).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BundlePayload {
    pub version: u32,
    pub serial: u64,
    pub network_name: String,
    pub subnet: Ipv4Cidr,
    #[serde(default)]
    pub relay_urls: Vec<RelayUrl>,
    pub devices: Vec<BundleDevice>,
    #[serde(default)]
    pub policy: PolicySpec,
    #[serde(default, skip_serializing_if = "DnsConfig::is_empty")]
    pub dns: DnsConfig,
    /// Optional Unix timestamp (seconds since epoch) after which data-plane
    /// traffic fails closed until a newer non-expired signed bundle is synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl BundlePayload {
    /// Parses and validates an unsigned bundle payload from TOML.
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        let payload: Self = toml::from_str(raw).context("failed to parse bundle payload TOML")?;
        payload.validate()?;
        Ok(payload)
    }

    /// Validates all membership, addressing, and policy invariants fail-closed.
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.version == BUNDLE_FORMAT_VERSION,
            "unsupported bundle payload version {} (expected {BUNDLE_FORMAT_VERSION})",
            self.version
        );
        ensure!(self.serial >= 1, "bundle serial must be >= 1");
        if let Some(exp) = self.expires_at {
            ensure!(exp >= 1, "bundle expires_at must be >= 1 when set");
        }
        ensure!(
            !self.network_name.trim().is_empty(),
            "bundle network_name must not be empty"
        );
        ensure!(
            (1..=30).contains(&self.subnet.network_length()),
            "bundle subnet {} must have prefix length 1..=30",
            self.subnet
        );
        ensure!(
            !self.devices.is_empty(),
            "bundle must declare at least one device"
        );

        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let mut advertised: Vec<Ipv4Cidr> = Vec::new();
        let net_addr = self.subnet.first_address();
        let bcast_addr = self.subnet.last_address();

        for dev in &self.devices {
            validate_device_name(&dev.name)?;
            ensure!(
                names.insert(dev.name.as_str()),
                "duplicate device name {:?} in bundle",
                dev.name
            );
            ensure!(
                ids.insert(dev.endpoint_id),
                "duplicate endpoint_id {} in bundle",
                dev.endpoint_id
            );
            ensure!(
                self.subnet.contains(&dev.ipv4) && dev.ipv4 != net_addr && dev.ipv4 != bcast_addr,
                "device {:?} IPv4 {} is not a valid host address inside {}",
                dev.name,
                dev.ipv4,
                self.subnet
            );
            ensure!(
                ips.insert(dev.ipv4),
                "duplicate device IPv4 {} in bundle",
                dev.ipv4
            );
            for tag in &dev.tags {
                validate_tag_name(tag)?;
            }
            for &cidr in &dev.advertise_routes {
                ensure!(
                    cidr.network_length() > 0,
                    "device {:?} advertise_routes must not contain 0.0.0.0/0; use exit_node = true",
                    dev.name
                );
                ensure!(
                    !cidrs_overlap(cidr, self.subnet),
                    "device {:?} advertise_route {} overlaps mesh subnet {}",
                    dev.name,
                    cidr,
                    self.subnet
                );
                ensure!(
                    !advertised.iter().any(|&other| cidrs_overlap(cidr, other)),
                    "device {:?} advertise_route {} overlaps another advertised route in bundle",
                    dev.name,
                    cidr
                );
                advertised.push(cidr);
            }
        }

        validate_policy_spec(&self.policy)?;
        validate_dns_config(&self.dns, &self.devices)?;
        Ok(())
    }

    /// Returns the delegated forward DNS zone if `name` equals or falls under
    /// a delegated subdomain (case-insensitive).
    pub fn delegated_zone_for_device(&self, name: &str) -> Option<&str> {
        self.dns.delegated_zone_for_device(name)
    }

    /// Looks up a device entry by its Ed25519 [`EndpointId`].
    pub fn device_by_id(&self, id: &EndpointId) -> Option<&BundleDevice> {
        self.devices.iter().find(|dev| &dev.endpoint_id == id)
    }

    /// Looks up a device entry by its hostname.
    pub fn device_by_name(&self, name: &str) -> Option<&BundleDevice> {
        self.devices
            .iter()
            .find(|dev| dev.name.eq_ignore_ascii_case(name))
    }
}

/// On-disk / on-wire signed bundle envelope.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBundleEnvelope {
    pub version: u32,
    pub signature: String,
    pub payload: String,
}

/// A verified signed bundle paired with its exact serialized bytes for gossip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBundle {
    raw_bytes: Vec<u8>,
    signature: Signature,
    payload: BundlePayload,
}

impl SignedBundle {
    /// Signs a validated [`BundlePayload`] with the offline admin secret key.
    pub fn sign(payload: &BundlePayload, admin_key: &SecretKey) -> anyhow::Result<Self> {
        payload.validate()?;
        let payload_toml =
            toml::to_string_pretty(payload).context("failed to serialize bundle payload")?;
        let signing_input = build_signing_input(payload_toml.as_bytes());
        let signature = admin_key.sign(&signing_input);

        let envelope = SignedBundleEnvelope {
            version: BUNDLE_FORMAT_VERSION,
            signature: crate::hex::encode(&signature.to_bytes()),
            payload: payload_toml,
        };
        let raw_bytes = toml::to_string(&envelope)
            .context("failed to serialize signed bundle envelope")?
            .into_bytes();
        ensure!(
            raw_bytes.len() <= MAX_BUNDLE_BYTES,
            "signed bundle size {} exceeds maximum {MAX_BUNDLE_BYTES} bytes",
            raw_bytes.len()
        );

        Ok(Self {
            raw_bytes,
            signature,
            payload: payload.clone(),
        })
    }

    /// Verifies a serialized signed bundle against the pinned `admin_pubkey`.
    pub fn verify_bytes(raw: &[u8], admin_pubkey: &PublicKey) -> anyhow::Result<Self> {
        ensure!(
            raw.len() <= MAX_BUNDLE_BYTES,
            "signed bundle size {} exceeds maximum {MAX_BUNDLE_BYTES} bytes",
            raw.len()
        );
        let text = std::str::from_utf8(raw).context("signed bundle is not valid UTF-8")?;
        let envelope: SignedBundleEnvelope =
            toml::from_str(text).context("failed to parse signed bundle envelope")?;
        ensure!(
            envelope.version == BUNDLE_FORMAT_VERSION,
            "unsupported signed bundle envelope version {} (expected {BUNDLE_FORMAT_VERSION})",
            envelope.version
        );

        let sig_bytes = decode_signature_hex(&envelope.signature)?;
        let signature = Signature::from_bytes(&sig_bytes);
        let signing_input = build_signing_input(envelope.payload.as_bytes());
        admin_pubkey
            .verify(&signing_input, &signature)
            .map_err(|_| anyhow::anyhow!("bundle signature verification failed"))?;

        let payload = BundlePayload::from_toml_str(&envelope.payload)?;
        let canonical = toml::to_string(&SignedBundleEnvelope {
            version: BUNDLE_FORMAT_VERSION,
            signature: crate::hex::encode(&signature.to_bytes()),
            payload: envelope.payload,
        })
        .context("failed to serialize canonical signed bundle envelope")?
        .into_bytes();
        ensure!(
            canonical.len() <= MAX_BUNDLE_BYTES,
            "canonical signed bundle size {} exceeds maximum {MAX_BUNDLE_BYTES} bytes",
            canonical.len()
        );
        Ok(Self {
            raw_bytes: canonical,
            signature,
            payload,
        })
    }

    /// Parses a signed bundle without checking its signature (CLI inspection only).
    pub fn parse_unverified(raw: &[u8]) -> anyhow::Result<(SignedBundleEnvelope, BundlePayload)> {
        ensure!(
            raw.len() <= MAX_BUNDLE_BYTES,
            "signed bundle size {} exceeds maximum {MAX_BUNDLE_BYTES} bytes",
            raw.len()
        );
        let text = std::str::from_utf8(raw).context("signed bundle is not valid UTF-8")?;
        let envelope: SignedBundleEnvelope =
            toml::from_str(text).context("failed to parse signed bundle envelope")?;
        ensure!(
            envelope.version == BUNDLE_FORMAT_VERSION,
            "unsupported signed bundle envelope version {}",
            envelope.version
        );
        let _ = decode_signature_hex(&envelope.signature)?;
        let payload = BundlePayload::from_toml_str(&envelope.payload)?;
        Ok((envelope, payload))
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }

    pub fn signature(&self) -> Signature {
        self.signature
    }

    pub fn payload(&self) -> &BundlePayload {
        &self.payload
    }

    pub fn serial(&self) -> u64 {
        self.payload.serial
    }
}

fn build_signing_input(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + payload.len());
    out.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    out.extend_from_slice(payload);
    out
}

fn decode_signature_hex(hex: &str) -> anyhow::Result<[u8; Signature::LENGTH]> {
    let trimmed = hex.trim();
    ensure!(
        trimmed.len() == SIGNATURE_HEX_LEN,
        "invalid signature length {}: expected {SIGNATURE_HEX_LEN} hex characters",
        trimmed.len()
    );
    crate::hex::decode_fixed::<{ Signature::LENGTH }>(trimmed)
        .ok_or_else(|| anyhow::anyhow!("non-hex character in signature"))
}

#[cfg(test)]
#[path = "../bundle_tests.rs"]
mod tests;
