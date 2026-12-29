//! Signed-bundle DNS name ↔ IPv4 catalog, zone delegations, and TLD validation.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::ensure;
use arc_swap::ArcSwap;
use cidr::Ipv4Cidr;

use crate::bundle::{BundlePayload, name_matches_zone, resolve_delegation_device};

/// Compiled DNS delegation entry mapping a normalized lowercase zone to ordered upstreams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDelegation {
    pub zone: String,
    pub is_reverse: bool,
    pub upstreams: Vec<SocketAddr>,
}

/// Immutable name ↔ IPv4 mapping and delegation table compiled from a verified signed bundle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsCatalog {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    /// Parent labels of multi-label device names and delegated subdomains
    /// (RFC 8020 empty non-terminals must return `NOERROR` NODATA rather than `NXDOMAIN`).
    empty_non_terminals: HashSet<String>,
    subnet: Option<Ipv4Cidr>,
    forward_delegations: Vec<CompiledDelegation>,
    reverse_delegations: Vec<CompiledDelegation>,
}

impl DnsCatalog {
    /// Builds a [`DnsCatalog`] from a verified [`BundlePayload`].
    pub fn from_bundle(payload: &BundlePayload) -> Self {
        let mut by_name = HashMap::with_capacity(payload.devices.len());
        let mut by_ip = HashMap::with_capacity(payload.devices.len());
        let mut empty_non_terminals = HashSet::new();
        for dev in &payload.devices {
            let lower = dev.name.to_ascii_lowercase();
            insert_ent_ancestors(&lower, &mut empty_non_terminals);
            by_ip.insert(dev.ipv4, lower.clone());
            by_name.insert(lower, dev.ipv4);
        }

        let mut forward_delegations = Vec::new();
        let mut reverse_delegations = Vec::new();
        for spec in &payload.dns.delegations {
            let upstreams: Vec<SocketAddr> = spec
                .devices
                .iter()
                .filter_map(|target| resolve_delegation_device(target, &payload.devices))
                .map(|dev| SocketAddr::new(IpAddr::V4(dev.ipv4), spec.port))
                .collect();
            if upstreams.is_empty() {
                continue;
            }
            let zone = spec.zone.to_ascii_lowercase();
            let is_reverse = spec.is_reverse_zone();
            if !is_reverse {
                insert_ent_ancestors(&zone, &mut empty_non_terminals);
                forward_delegations.push(CompiledDelegation {
                    zone,
                    is_reverse,
                    upstreams,
                });
            } else {
                reverse_delegations.push(CompiledDelegation {
                    zone,
                    is_reverse,
                    upstreams,
                });
            }
        }

        Self {
            by_name,
            by_ip,
            empty_non_terminals,
            subnet: Some(payload.subnet),
            forward_delegations,
            reverse_delegations,
        }
    }

    /// Builds a [`DnsCatalog`] from explicit `(name, ipv4)` pairs (tests / static mode).
    pub fn from_entries(entries: impl IntoIterator<Item = (String, Ipv4Addr)>) -> Self {
        let mut by_name = HashMap::new();
        let mut by_ip = HashMap::new();
        let mut empty_non_terminals = HashSet::new();
        for (name, ip) in entries {
            let lower = name.to_ascii_lowercase();
            insert_ent_ancestors(&lower, &mut empty_non_terminals);
            by_ip.insert(ip, lower.clone());
            by_name.insert(lower, ip);
        }
        Self {
            by_name,
            by_ip,
            empty_non_terminals,
            subnet: None,
            forward_delegations: Vec::new(),
            reverse_delegations: Vec::new(),
        }
    }

    /// Attaches explicit compiled delegations (primarily for tests).
    pub fn with_delegations(mut self, delegations: Vec<CompiledDelegation>) -> Self {
        for mut d in delegations {
            d.zone = d.zone.to_ascii_lowercase();
            if d.is_reverse {
                self.reverse_delegations.push(d);
            } else {
                insert_ent_ancestors(&d.zone, &mut self.empty_non_terminals);
                self.forward_delegations.push(d);
            }
        }
        self
    }

    pub fn resolve_name(&self, name: &str) -> Option<Ipv4Addr> {
        if let Some(&ip) = self.by_name.get(name) {
            return Some(ip);
        }
        self.by_name.get(&name.to_ascii_lowercase()).copied()
    }

    pub fn is_empty_non_terminal(&self, name: &str) -> bool {
        self.empty_non_terminals.contains(name)
            || self
                .empty_non_terminals
                .contains(&name.to_ascii_lowercase())
    }

    pub fn contains_subnet_ip(&self, ip: Ipv4Addr) -> bool {
        self.subnet.is_some_and(|cidr| cidr.contains(&ip))
    }

    pub fn resolve_ip(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    /// Returns ordered upstream forwarders if `host_under_tld` (without `.<tld>`)
    /// matches a delegated forward subdomain.
    pub fn match_forward_delegation(&self, host_under_tld: &str) -> Option<&[SocketAddr]> {
        let lower = host_under_tld.to_ascii_lowercase();
        self.forward_delegations
            .iter()
            .find(|d| name_matches_zone(&lower, &d.zone))
            .map(|d| d.upstreams.as_slice())
    }

    /// Returns ordered upstream forwarders if a full lowercased `qname`
    /// matches a delegated `in-addr.arpa` reverse zone.
    pub fn match_reverse_delegation(&self, qname_lower: &str) -> Option<&[SocketAddr]> {
        self.reverse_delegations
            .iter()
            .find(|d| name_matches_zone(qname_lower, &d.zone))
            .map(|d| d.upstreams.as_slice())
    }

    pub fn delegation_count(&self) -> usize {
        self.forward_delegations.len() + self.reverse_delegations.len()
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

/// Shared, lock-free handle to the live [`DnsCatalog`].
#[derive(Debug, Clone)]
pub struct DnsCatalogHandle {
    inner: Arc<ArcSwap<DnsCatalog>>,
}

impl DnsCatalogHandle {
    pub fn new(initial: DnsCatalog) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(initial)),
        }
    }

    pub fn update(&self, next: DnsCatalog) {
        self.inner.store(Arc::new(next));
    }

    pub fn load(&self) -> Arc<DnsCatalog> {
        self.inner.load_full()
    }
}

fn insert_ent_ancestors(name: &str, out: &mut HashSet<String>) {
    let mut rest = name;
    while let Some((_, parent)) = rest.split_once('.') {
        if !parent.is_empty() {
            out.insert(parent.to_owned());
        }
        rest = parent;
    }
}

/// Validates a configured mesh DNS TLD (e.g. `"mesh"`).
pub fn validate_dns_tld(tld: &str) -> anyhow::Result<()> {
    ensure!(
        (1..=32).contains(&tld.len()),
        "dns_tld {tld:?} must be 1..=32 characters"
    );
    ensure!(
        !tld.starts_with('-') && !tld.ends_with('-'),
        "dns_tld {tld:?} must not start or end with '-'"
    );
    ensure!(
        tld.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "dns_tld {tld:?} must contain only lowercase ASCII letters, digits, or '-'"
    );
    Ok(())
}
