//! Declarative policy schema and selector/name validation helpers for signed bundles.

use anyhow::{Context as _, bail, ensure};
use cidr::Ipv4Cidr;
use serde::{Deserialize, Serialize};

/// Protocol selector in a policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyProto {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// One or more protocol selectors in a policy rule (`"tcp"` or `["tcp", "udp"]`).
///
/// Single-element lists serialize as a plain string (`proto = "tcp"`) so
/// bundles that do not use array `proto` remain byte-compatible with older nodes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyProtos(Vec<PolicyProto>);

impl PolicyProtos {
    pub fn single(proto: PolicyProto) -> Self {
        Self(vec![proto])
    }

    pub fn from_vec(protos: Vec<PolicyProto>) -> Self {
        Self(protos)
    }

    pub fn as_slice(&self) -> &[PolicyProto] {
        &self.0
    }
}

impl From<PolicyProto> for PolicyProtos {
    fn from(proto: PolicyProto) -> Self {
        Self::single(proto)
    }
}

impl From<Vec<PolicyProto>> for PolicyProtos {
    fn from(protos: Vec<PolicyProto>) -> Self {
        Self(protos)
    }
}

impl Serialize for PolicyProtos {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let [single] = self.0.as_slice() {
            single.serialize(serializer)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for PolicyProtos {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawProtos {
            One(PolicyProto),
            Many(Vec<PolicyProto>),
        }
        match RawProtos::deserialize(deserializer)? {
            RawProtos::One(p) => Ok(Self(vec![p])),
            RawProtos::Many(v) => Ok(Self(v)),
        }
    }
}

/// Port match specification inside a policy rule (`"*"`, `22`, `"22"`, `"8000-8080"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortRange {
    Any,
    Range { start: u16, end: u16 },
}

impl PortRange {
    pub fn matches(self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Range { start, end } => (start..=end).contains(&port),
        }
    }

    pub fn parse_str(raw: &str) -> anyhow::Result<Self> {
        let s = raw.trim();
        if s == "*" {
            return Ok(Self::Any);
        }
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .with_context(|| format!("invalid start port in range {raw:?}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .with_context(|| format!("invalid end port in range {raw:?}"))?;
            ensure!(
                start >= 1 && start <= end,
                "invalid port range {raw:?}: expected 1 <= start <= end"
            );
            return Ok(Self::Range { start, end });
        }
        let port: u16 = s
            .parse()
            .with_context(|| format!("invalid port specification {raw:?}"))?;
        ensure!(port >= 1, "port 0 is not allowed in policy rule");
        Ok(Self::Range {
            start: port,
            end: port,
        })
    }
}

impl Serialize for PortRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Any => serializer.serialize_str("*"),
            Self::Range { start, end } if start == end => serializer.serialize_u16(start),
            Self::Range { start, end } => serializer.serialize_str(&format!("{start}-{end}")),
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawPort {
            Num(u16),
            Text(String),
        }
        match RawPort::deserialize(deserializer)? {
            RawPort::Num(0) => Err(serde::de::Error::custom("port 0 is not allowed")),
            RawPort::Num(p) => Ok(Self::Range { start: p, end: p }),
            RawPort::Text(s) => Self::parse_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

/// One allow rule inside `[policy]`. Traffic not matching any rule is denied.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleSpec {
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub proto: PolicyProtos,
    #[serde(default)]
    pub ports: Vec<PortRange>,
}

/// Declarative mesh policy section carried inside a signed bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    #[serde(default)]
    pub rules: Vec<PolicyRuleSpec>,
}

pub(crate) fn validate_policy_spec(policy: &PolicySpec) -> anyhow::Result<()> {
    for (idx, rule) in policy.rules.iter().enumerate() {
        ensure!(!rule.src.is_empty(), "policy rule #{idx} has empty src");
        ensure!(!rule.dst.is_empty(), "policy rule #{idx} has empty dst");
        for sel in &rule.src {
            validate_src_selector(sel)
                .with_context(|| format!("invalid src selector in rule #{idx}"))?;
        }
        for sel in &rule.dst {
            validate_dst_selector(sel)
                .with_context(|| format!("invalid dst selector in rule #{idx}"))?;
        }
        validate_rule_protos(idx, rule.proto.as_slice(), &rule.ports)?;
    }
    Ok(())
}

fn validate_rule_protos(
    idx: usize,
    protos: &[PolicyProto],
    ports: &[PortRange],
) -> anyhow::Result<()> {
    ensure!(!protos.is_empty(), "policy rule #{idx} has empty proto");
    for (i, &proto) in protos.iter().enumerate() {
        ensure!(
            !protos[..i].contains(&proto),
            "policy rule #{idx} lists duplicate proto {proto:?}"
        );
        if protos.len() > 1 {
            ensure!(
                proto != PolicyProto::Any,
                "policy rule #{idx} cannot combine \"any\" with other protocols in proto array"
            );
        }
        match proto {
            PolicyProto::Tcp | PolicyProto::Udp => {
                ensure!(
                    !ports.is_empty(),
                    "policy rule #{idx} ({proto:?}) must specify at least one port or \"*\""
                );
            }
            PolicyProto::Icmp => {
                ensure!(
                    ports.is_empty(),
                    "policy rule #{idx} (icmp) must not specify ports"
                );
            }
            PolicyProto::Any => {
                ensure!(
                    ports.is_empty() || ports == [PortRange::Any],
                    "policy rule #{idx} (any) cannot restrict specific ports; use tcp/udp rules"
                );
            }
        }
    }
    Ok(())
}

pub(super) fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

fn validate_src_selector(sel: &str) -> anyhow::Result<()> {
    if sel == "*" {
        return Ok(());
    }
    if let Some(name) = sel.strip_prefix("device:") {
        return validate_device_name(name);
    }
    if let Some(tag) = sel.strip_prefix("tag:") {
        return validate_tag_name(tag);
    }
    bail!("unsupported src selector {sel:?}: expected \"*\", \"device:<name>\", or \"tag:<tag>\"")
}

fn validate_dst_selector(sel: &str) -> anyhow::Result<()> {
    if sel == "exit" {
        return Ok(());
    }
    if let Some(raw_cidr) = sel.strip_prefix("cidr:") {
        let cidr: Ipv4Cidr = raw_cidr
            .parse()
            .with_context(|| format!("invalid CIDR in selector {sel:?}"))?;
        ensure!(
            cidr.network_length() > 0,
            "cidr:0.0.0.0/0 is not allowed in policy; use \"exit\" instead"
        );
        return Ok(());
    }
    validate_src_selector(sel).map_err(|_| {
        anyhow::anyhow!(
            "unsupported dst selector {sel:?}: expected \"*\", \"device:<name>\", \"tag:<tag>\", \"cidr:<ipv4/prefix>\", or \"exit\""
        )
    })
}

/// Maximum total length of a dotted device name (leaves room for `.<tld>` within
/// the 253-character RFC 1035 domain name limit).
const MAX_DEVICE_NAME_LEN: usize = 190;

/// Validates a device name as one or more dot-separated RFC 1035 DNS labels
/// (for example `"server1"`, `"files.us-east"`, or `"prod.api"`).
pub fn validate_device_name(name: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=MAX_DEVICE_NAME_LEN).contains(&name.len()),
        "device name {name:?} must be 1..={MAX_DEVICE_NAME_LEN} characters"
    );
    for label in name.split('.') {
        ensure!(
            (1..=63).contains(&label.len()),
            "device name {name:?} contains an empty or >63-char label"
        );
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "device name {name:?} label {label:?} must not start or end with '-'"
        );
        ensure!(
            label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "device name {name:?} must contain only lowercase ASCII letters, digits, '-', or '.'"
        );
    }
    Ok(())
}

pub(super) fn validate_tag_name(tag: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=32).contains(&tag.len()),
        "tag {tag:?} must be 1..=32 characters"
    );
    ensure!(
        tag.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
        "tag {tag:?} must contain only lowercase ASCII letters, digits, '-', or '_'"
    );
    Ok(())
}
