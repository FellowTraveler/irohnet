//! Declarative DNS zone delegation schema and validation for signed bundles.

use std::collections::BTreeSet;

use anyhow::{Context as _, bail, ensure};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use super::{BundleDevice, policy_spec::validate_device_name};

/// Default DNS port for delegated zone forwarders (RFC 1035).
pub const DEFAULT_DELEGATION_PORT: u16 = 53;

const IN_ADDR_ARPA_SUFFIX: &str = ".in-addr.arpa";

fn default_delegation_port() -> u16 {
    DEFAULT_DELEGATION_PORT
}

fn is_default_port(port: &u16) -> bool {
    *port == DEFAULT_DELEGATION_PORT
}

/// One delegated DNS zone forwarded to one or more enrolled mesh devices.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsDelegationSpec {
    /// Delegated zone: either a relative subdomain under `<dns_tld>` (for example
    /// `"ipa"` to delegate `ipa.<tld>` and `*.ipa.<tld>`) or an IPv4 reverse zone
    /// ending in `.in-addr.arpa` (for example `"75.10.in-addr.arpa"`).
    pub zone: String,
    /// Ordered list of enrolled device names or 64-hex `EndpointId`s to forward
    /// queries to (tried in order on timeout/failure).
    pub devices: Vec<String>,
    /// Upstream DNS port on each target device (UDP and TCP). Defaults to 53.
    #[serde(
        default = "default_delegation_port",
        skip_serializing_if = "is_default_port"
    )]
    pub port: u16,
}

impl DnsDelegationSpec {
    /// Returns `true` if this delegation targets an `in-addr.arpa` reverse zone.
    pub fn is_reverse_zone(&self) -> bool {
        is_reverse_zone_name(&self.zone)
    }
}

/// Optional DNS configuration section carried inside a signed bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<DnsDelegationSpec>,
}

impl DnsConfig {
    /// Returns `true` when no DNS delegations are configured.
    pub fn is_empty(&self) -> bool {
        self.delegations.is_empty()
    }

    /// Returns the delegated forward zone name if `device_name` equals or falls
    /// underneath a delegated subdomain (case-insensitive).
    pub fn delegated_zone_for_device<'a>(&'a self, device_name: &str) -> Option<&'a str> {
        let lower = device_name.to_ascii_lowercase();
        self.delegations
            .iter()
            .filter(|d| !d.is_reverse_zone())
            .find(|d| name_matches_zone(&lower, &d.zone))
            .map(|d| d.zone.as_str())
    }
}

/// Returns `true` if `zone` ends with `.in-addr.arpa` (case-insensitive).
pub fn is_reverse_zone_name(zone: &str) -> bool {
    zone.to_ascii_lowercase().ends_with(IN_ADDR_ARPA_SUFFIX)
}

/// Returns `true` if lowercase `name` equals `zone` or is a descendant (`*.zone`).
pub(crate) fn name_matches_zone(lower_name: &str, lower_zone: &str) -> bool {
    if lower_name == lower_zone {
        return true;
    }
    lower_name
        .strip_suffix(lower_zone)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Resolves a delegation target string (enrolled device name or `EndpointId`) to
/// its [`BundleDevice`] entry in `devices`.
pub fn resolve_delegation_device<'a>(
    target: &str,
    devices: &'a [BundleDevice],
) -> Option<&'a BundleDevice> {
    if let Some(dev) = devices.iter().find(|d| d.name.eq_ignore_ascii_case(target)) {
        return Some(dev);
    }
    let id: EndpointId = target.parse().ok()?;
    devices.iter().find(|d| d.endpoint_id == id)
}

pub(crate) fn validate_dns_config(dns: &DnsConfig, devices: &[BundleDevice]) -> anyhow::Result<()> {
    let mut forward_zones: Vec<&str> = Vec::new();
    let mut reverse_zones: Vec<&str> = Vec::new();

    for (idx, delegation) in dns.delegations.iter().enumerate() {
        validate_delegation_zone(&delegation.zone)
            .with_context(|| format!("invalid DNS delegation #{idx}"))?;
        ensure!(
            delegation.port > 0,
            "DNS delegation #{idx} ({:?}) port must be >= 1",
            delegation.zone
        );
        validate_delegation_targets(idx, delegation, devices)?;

        let existing = if delegation.is_reverse_zone() {
            &mut reverse_zones
        } else {
            &mut forward_zones
        };
        check_zone_overlap(&delegation.zone, existing)?;
        existing.push(&delegation.zone);
    }

    for dev in devices {
        if let Some(zone) = dns.delegated_zone_for_device(&dev.name) {
            bail!(
                "device {:?} cannot be registered inside delegated DNS zone {:?}",
                dev.name,
                zone
            );
        }
    }
    Ok(())
}

fn validate_delegation_zone(zone: &str) -> anyhow::Result<()> {
    if zone == "in-addr.arpa" || zone == "arpa" {
        bail!(
            "delegated zone {zone:?} is too broad; specify at least one IPv4 octet before .in-addr.arpa"
        );
    }
    if let Some(prefix) = zone.strip_suffix(IN_ADDR_ARPA_SUFFIX) {
        return validate_reverse_prefix(zone, prefix);
    }
    ensure!(
        !zone.to_ascii_lowercase().ends_with(".arpa"),
        "unsupported .arpa delegation {zone:?}; only IPv4 <octets>.in-addr.arpa is supported"
    );
    validate_device_name(zone).with_context(|| format!("invalid delegated subdomain {zone:?}"))
}

fn validate_reverse_prefix(zone: &str, prefix: &str) -> anyhow::Result<()> {
    let labels: Vec<&str> = prefix.split('.').collect();
    ensure!(
        (1..=4).contains(&labels.len()),
        "reverse zone {zone:?} must have 1..=4 IPv4 octet labels before .in-addr.arpa"
    );
    for label in labels {
        let valid = !label.is_empty()
            && label.len() <= 3
            && label.bytes().all(|b| b.is_ascii_digit())
            && !(label.len() > 1 && label.starts_with('0'))
            && label.parse::<u8>().is_ok();
        ensure!(
            valid,
            "reverse zone {zone:?} contains invalid IPv4 octet label {label:?}"
        );
    }
    Ok(())
}

fn validate_delegation_targets(
    idx: usize,
    delegation: &DnsDelegationSpec,
    devices: &[BundleDevice],
) -> anyhow::Result<()> {
    ensure!(
        !delegation.devices.is_empty(),
        "DNS delegation #{idx} ({:?}) must specify at least one target device",
        delegation.zone
    );
    let mut seen_ids = BTreeSet::new();
    for target in &delegation.devices {
        let trimmed = target.trim();
        ensure!(
            trimmed == target && !trimmed.is_empty(),
            "DNS delegation #{idx} ({:?}) has empty or whitespace-padded device target {target:?}",
            delegation.zone
        );
        let Some(dev) = resolve_delegation_device(target, devices) else {
            bail!(
                "DNS delegation #{idx} ({:?}) references unknown device {target:?} \
                 (must be an enrolled device name or endpoint_id in [[devices]])",
                delegation.zone
            );
        };
        ensure!(
            seen_ids.insert(dev.endpoint_id),
            "DNS delegation #{idx} ({:?}) lists device {:?} ({}) more than once",
            delegation.zone,
            dev.name,
            dev.endpoint_id
        );
    }
    Ok(())
}

fn check_zone_overlap(zone: &str, existing: &[&str]) -> anyhow::Result<()> {
    for &other in existing {
        ensure!(zone != other, "duplicate DNS delegation for zone {zone:?}");
        ensure!(
            !name_matches_zone(zone, other) && !name_matches_zone(other, zone),
            "overlapping DNS delegations {zone:?} and {other:?} are not allowed"
        );
    }
    Ok(())
}
