//! Compiled deny-by-default mesh policy evaluator (design spec §3).
//!
//! Compiles a verified [`BundlePayload`] into fast lookup tables mapping
//! [`EndpointId`] ↔ virtual IPv4 and pre-resolved `(src, dst, proto, ports)`
//! rules. Any traffic not matched by an explicit allow rule is denied.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};

use cidr::Ipv4Cidr;
use iroh::EndpointId;

use crate::bundle::{BundlePayload, PolicyProto, PortRange};

/// Supported L4 protocols inspected by the mesh guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpProto {
    Tcp,
    Udp,
    Icmp,
}

/// Verified identity of one enrolled mesh device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub name: String,
    pub endpoint_id: EndpointId,
    pub ipv4: Ipv4Addr,
    pub advertise_routes: Vec<Ipv4Cidr>,
    pub exit_node: bool,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    src: HashSet<EndpointId>,
    dst_devices: HashSet<EndpointId>,
    dst_cidrs: Vec<Ipv4Cidr>,
    dst_exit: bool,
    protos: Vec<PolicyProto>,
    ports: Vec<PortRange>,
}

/// Immutable, compiled membership + policy snapshot derived from one verified
/// signed bundle.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    serial: u64,
    expires_at: Option<u64>,
    subnet: Ipv4Cidr,
    by_id: HashMap<EndpointId, DeviceIdentity>,
    by_ip: HashMap<Ipv4Addr, EndpointId>,
    rules: Vec<CompiledRule>,
}

impl CompiledPolicy {
    /// Compiles a validated [`BundlePayload`] into a [`CompiledPolicy`].
    pub fn compile(payload: &BundlePayload) -> anyhow::Result<Self> {
        payload.validate()?;

        let mut by_id = HashMap::with_capacity(payload.devices.len());
        let mut by_ip = HashMap::with_capacity(payload.devices.len());
        let mut by_name: HashMap<&str, EndpointId> = HashMap::with_capacity(payload.devices.len());
        let mut by_tag: HashMap<&str, Vec<EndpointId>> = HashMap::new();
        let mut all_ids = HashSet::with_capacity(payload.devices.len());

        for dev in &payload.devices {
            all_ids.insert(dev.endpoint_id);
            by_name.insert(dev.name.as_str(), dev.endpoint_id);
            for tag in &dev.tags {
                by_tag
                    .entry(tag.as_str())
                    .or_default()
                    .push(dev.endpoint_id);
            }
            by_ip.insert(dev.ipv4, dev.endpoint_id);
            by_id.insert(
                dev.endpoint_id,
                DeviceIdentity {
                    name: dev.name.clone(),
                    endpoint_id: dev.endpoint_id,
                    ipv4: dev.ipv4,
                    advertise_routes: dev.advertise_routes.clone(),
                    exit_node: dev.exit_node,
                },
            );
        }

        let mut rules = Vec::with_capacity(payload.policy.rules.len());
        for rule in &payload.policy.rules {
            let src = resolve_device_selectors(&rule.src, &all_ids, &by_name, &by_tag);
            let (dst_devices, dst_cidrs, dst_exit) =
                resolve_dst_selectors(&rule.dst, &all_ids, &by_name, &by_tag);
            rules.push(CompiledRule {
                src,
                dst_devices,
                dst_cidrs,
                dst_exit,
                protos: rule.proto.as_slice().to_vec(),
                ports: rule.ports.clone(),
            });
        }

        Ok(Self {
            serial: payload.serial,
            expires_at: payload.expires_at,
            subnet: payload.subnet,
            by_id,
            by_ip,
            rules,
        })
    }

    pub fn serial(&self) -> u64 {
        self.serial
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    /// Returns `true` if this bundle carries an `expires_at` timestamp that has
    /// elapsed at `now_unix_secs`.
    pub fn is_expired_at(&self, now_unix_secs: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_unix_secs >= exp)
    }

    /// Returns `true` if this bundle has expired according to wall-clock time.
    pub fn is_expired(&self) -> bool {
        let Some(exp) = self.expires_at else {
            return false;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        now >= exp
    }

    pub fn subnet(&self) -> Ipv4Cidr {
        self.subnet
    }

    pub fn is_member(&self, id: &EndpointId) -> bool {
        self.by_id.contains_key(id)
    }

    pub fn device(&self, id: &EndpointId) -> Option<&DeviceIdentity> {
        self.by_id.get(id)
    }

    pub fn ipv4_of(&self, id: &EndpointId) -> Option<Ipv4Addr> {
        self.by_id.get(id).map(|dev| dev.ipv4)
    }

    pub fn owner_of_ip(&self, ip: Ipv4Addr) -> Option<EndpointId> {
        self.by_ip.get(&ip).copied()
    }

    pub fn member_ids(&self) -> impl Iterator<Item = EndpointId> + '_ {
        self.by_id.keys().copied()
    }

    pub fn is_exit_node(&self, id: &EndpointId) -> bool {
        self.by_id.get(id).is_some_and(|dev| dev.exit_node)
    }

    pub fn advertises_ip(&self, id: &EndpointId, ip: Ipv4Addr) -> bool {
        self.by_id
            .get(id)
            .is_some_and(|dev| dev.advertise_routes.iter().any(|cidr| cidr.contains(&ip)))
    }

    /// Returns `true` if any enrolled device advertises a subnet route containing `ip`.
    pub fn any_advertises_ip(&self, ip: Ipv4Addr) -> bool {
        self.by_id
            .values()
            .any(|dev| dev.advertise_routes.iter().any(|cidr| cidr.contains(&ip)))
    }

    /// Evaluates whether `src` is explicitly permitted to initiate traffic to
    /// mesh device `dst` using `proto` and optional `dst_port`. Deny-by-default.
    pub fn allows(
        &self,
        src: EndpointId,
        dst: EndpointId,
        proto: IpProto,
        dst_port: Option<u16>,
    ) -> bool {
        if !self.is_member(&src) || !self.is_member(&dst) {
            return false;
        }
        self.rules.iter().any(|rule| {
            rule.src.contains(&src)
                && rule.dst_devices.contains(&dst)
                && proto_and_port_match(rule, proto, dst_port)
        })
    }

    /// Evaluates whether `src` is permitted to reach external subnet host `dst_ip`.
    pub fn allows_cidr(
        &self,
        src: EndpointId,
        dst_ip: Ipv4Addr,
        proto: IpProto,
        dst_port: Option<u16>,
    ) -> bool {
        if !self.is_member(&src) {
            return false;
        }
        self.rules.iter().any(|rule| {
            rule.src.contains(&src)
                && rule.dst_cidrs.iter().any(|cidr| cidr.contains(&dst_ip))
                && proto_and_port_match(rule, proto, dst_port)
        })
    }

    /// Evaluates whether `src` is permitted to send traffic out an exit node.
    pub fn allows_exit(&self, src: EndpointId, proto: IpProto, dst_port: Option<u16>) -> bool {
        if !self.is_member(&src) {
            return false;
        }
        self.rules.iter().any(|rule| {
            rule.src.contains(&src) && rule.dst_exit && proto_and_port_match(rule, proto, dst_port)
        })
    }

    /// Zero-allocation check matching `self.policy_peers(local_id).contains(&remote_id)`.
    pub fn is_policy_peer(&self, local_id: EndpointId, remote_id: EndpointId) -> bool {
        if local_id == remote_id {
            return false;
        }
        let (Some(local_dev), Some(remote_dev)) =
            (self.by_id.get(&local_id), self.by_id.get(&remote_id))
        else {
            return false;
        };
        self.rules.iter().any(|rule| {
            (rule.src.contains(&local_id)
                && (rule.dst_devices.contains(&remote_id)
                    || local_matches_gateway_rule(remote_dev, rule)))
                || (rule.src.contains(&remote_id)
                    && (rule.dst_devices.contains(&local_id)
                        || local_matches_gateway_rule(local_dev, rule)))
        })
    }

    /// Returns the exact set of remote enrolled peers with which `local_id` can
    /// legally exchange any data-plane traffic under this policy (either
    /// direction): direct device rules, overlapping `cidr:` subnet routes, or
    /// `exit` node rules.
    pub fn policy_peers(&self, local_id: EndpointId) -> HashSet<EndpointId> {
        let Some(local_dev) = self.by_id.get(&local_id) else {
            return HashSet::new();
        };
        let mut peers = HashSet::new();
        for rule in &self.rules {
            if rule.src.contains(&local_id) {
                peers.extend(rule.dst_devices.iter().copied());
                self.extend_matching_gateways(&mut peers, rule);
            }
            if rule.dst_devices.contains(&local_id) || local_matches_gateway_rule(local_dev, rule) {
                peers.extend(rule.src.iter().copied());
            }
        }
        peers.remove(&local_id);
        peers
    }

    fn extend_matching_gateways(&self, peers: &mut HashSet<EndpointId>, rule: &CompiledRule) {
        if rule.dst_cidrs.is_empty() && !rule.dst_exit {
            return;
        }
        for (&peer_id, dev) in &self.by_id {
            if local_matches_gateway_rule(dev, rule) {
                peers.insert(peer_id);
            }
        }
    }
}

fn local_matches_gateway_rule(dev: &DeviceIdentity, rule: &CompiledRule) -> bool {
    (rule.dst_exit && dev.exit_node)
        || dev.advertise_routes.iter().any(|route| {
            rule.dst_cidrs
                .iter()
                .any(|dst| cidrs_overlap_v4(*route, *dst))
        })
}

fn cidrs_overlap_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

fn resolve_device_selectors(
    selectors: &[String],
    all_ids: &HashSet<EndpointId>,
    by_name: &HashMap<&str, EndpointId>,
    by_tag: &HashMap<&str, Vec<EndpointId>>,
) -> HashSet<EndpointId> {
    let mut out = HashSet::new();
    for sel in selectors {
        if sel == "*" {
            out.extend(all_ids.iter().copied());
        } else if let Some(name) = sel.strip_prefix("device:") {
            if let Some(&id) = by_name.get(name) {
                out.insert(id);
            }
        } else if let Some(tag) = sel.strip_prefix("tag:")
            && let Some(ids) = by_tag.get(tag)
        {
            out.extend(ids.iter().copied());
        }
    }
    out
}

fn resolve_dst_selectors(
    selectors: &[String],
    all_ids: &HashSet<EndpointId>,
    by_name: &HashMap<&str, EndpointId>,
    by_tag: &HashMap<&str, Vec<EndpointId>>,
) -> (HashSet<EndpointId>, Vec<Ipv4Cidr>, bool) {
    let mut devices = HashSet::new();
    let mut cidrs = Vec::new();
    let mut exit = false;
    for sel in selectors {
        if sel == "exit" {
            exit = true;
        } else if let Some(raw_cidr) = sel.strip_prefix("cidr:") {
            if let Ok(cidr) = raw_cidr.parse::<Ipv4Cidr>() {
                cidrs.push(cidr);
            }
        } else if sel == "*" {
            devices.extend(all_ids.iter().copied());
        } else if let Some(name) = sel.strip_prefix("device:") {
            if let Some(&id) = by_name.get(name) {
                devices.insert(id);
            }
        } else if let Some(tag) = sel.strip_prefix("tag:")
            && let Some(ids) = by_tag.get(tag)
        {
            devices.extend(ids.iter().copied());
        }
    }
    (devices, cidrs, exit)
}

fn proto_and_port_match(rule: &CompiledRule, proto: IpProto, dst_port: Option<u16>) -> bool {
    rule.protos.iter().any(|&allowed| match (allowed, proto) {
        (PolicyProto::Any, _) => true,
        (PolicyProto::Icmp, IpProto::Icmp) => true,
        (PolicyProto::Tcp, IpProto::Tcp) | (PolicyProto::Udp, IpProto::Udp) => {
            dst_port.is_some_and(|port| rule.ports.iter().any(|range| range.matches(port)))
        }
        _ => false,
    })
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
