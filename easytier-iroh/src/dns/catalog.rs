//! Signed-bundle DNS name ↔ IPv4 catalog and TLD validation.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::Arc,
};

use anyhow::ensure;
use arc_swap::ArcSwap;
use cidr::Ipv4Cidr;

use crate::bundle::BundlePayload;

/// Immutable name ↔ IPv4 mapping compiled from a verified signed bundle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsCatalog {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    /// Parent labels of multi-label device names (RFC 8020 empty non-terminals
    /// must return `NOERROR` NODATA rather than `NXDOMAIN`).
    empty_non_terminals: HashSet<String>,
    subnet: Option<Ipv4Cidr>,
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
        Self {
            by_name,
            by_ip,
            empty_non_terminals,
            subnet: Some(payload.subnet),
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
        }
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
