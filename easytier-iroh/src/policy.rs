//! Compiled deny-by-default mesh policy evaluator (design spec §3).
//!
//! Compiles a verified [`BundlePayload`] into fast lookup tables mapping
//! [`EndpointId`] ↔ virtual IPv4 and pre-resolved `(src, dst, proto, ports)`
//! rules. Any traffic not matched by an explicit allow rule is denied.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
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
    proto: PolicyProto,
    ports: Vec<PortRange>,
}

/// Immutable, compiled membership + policy snapshot derived from one verified
/// signed bundle.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    serial: u64,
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
                proto: rule.proto,
                ports: rule.ports.clone(),
            });
        }

        Ok(Self {
            serial: payload.serial,
            subnet: payload.subnet,
            by_id,
            by_ip,
            rules,
        })
    }

    pub fn serial(&self) -> u64 {
        self.serial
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
    match (rule.proto, proto) {
        (PolicyProto::Any, _) => true,
        (PolicyProto::Icmp, IpProto::Icmp) => true,
        (PolicyProto::Tcp, IpProto::Tcp) | (PolicyProto::Udp, IpProto::Udp) => {
            let Some(port) = dst_port else {
                return false;
            };
            rule.ports.iter().any(|range| range.matches(port))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;
    use crate::bundle::{BUNDLE_FORMAT_VERSION, BundleDevice, PolicyRuleSpec, PolicySpec};

    fn test_bundle(
        id_a: EndpointId,
        id_b: EndpointId,
        rules: Vec<PolicyRuleSpec>,
    ) -> BundlePayload {
        BundlePayload {
            version: BUNDLE_FORMAT_VERSION,
            serial: 1,
            network_name: "irohnet".to_owned(),
            subnet: "10.77.0.0/16".parse().unwrap(),
            relay_urls: Vec::new(),
            devices: vec![
                BundleDevice {
                    name: "arm".to_owned(),
                    endpoint_id: id_a,
                    ipv4: "10.77.0.1".parse().unwrap(),
                    tags: vec!["admin".to_owned()],
                    direct_addrs: Vec::new(),
                    advertise_routes: Vec::new(),
                    exit_node: false,
                },
                BundleDevice {
                    name: "intel".to_owned(),
                    endpoint_id: id_b,
                    ipv4: "10.77.0.2".parse().unwrap(),
                    tags: vec!["workstation".to_owned()],
                    direct_addrs: Vec::new(),
                    advertise_routes: vec!["198.51.100.0/24".parse().unwrap()],
                    exit_node: true,
                },
            ],
            policy: PolicySpec { rules },
        }
    }

    #[test]
    fn empty_policy_denies_all_traffic_by_default() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let policy = CompiledPolicy::compile(&test_bundle(a, b, Vec::new())).unwrap();

        assert!(!policy.allows(a, b, IpProto::Tcp, Some(22)));
        assert!(!policy.allows(a, b, IpProto::Udp, Some(53)));
        assert!(!policy.allows(a, b, IpProto::Icmp, None));
    }

    #[test]
    fn evaluates_device_tag_port_ranges_and_directionality() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let outsider = SecretKey::generate().public();
        let payload = test_bundle(
            a,
            b,
            vec![
                PolicyRuleSpec {
                    src: vec!["tag:admin".to_owned()],
                    dst: vec!["device:intel".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![
                        PortRange::Range { start: 22, end: 22 },
                        PortRange::Range {
                            start: 5900,
                            end: 5905,
                        },
                    ],
                },
                PolicyRuleSpec {
                    src: vec!["*".to_owned()],
                    dst: vec!["*".to_owned()],
                    proto: PolicyProto::Icmp,
                    ports: Vec::new(),
                },
            ],
        );
        let policy = CompiledPolicy::compile(&payload).unwrap();

        assert!(policy.allows(a, b, IpProto::Tcp, Some(22)));
        assert!(policy.allows(a, b, IpProto::Tcp, Some(5900)));
        assert!(policy.allows(a, b, IpProto::Tcp, Some(5905)));
        assert!(!policy.allows(a, b, IpProto::Tcp, Some(80)));
        assert!(!policy.allows(a, b, IpProto::Udp, Some(22)));
        // Reverse direction is NOT allowed by the rule (handled by conntrack for replies).
        assert!(!policy.allows(b, a, IpProto::Tcp, Some(22)));
        // ICMP allowed both ways.
        assert!(policy.allows(a, b, IpProto::Icmp, None));
        assert!(policy.allows(b, a, IpProto::Icmp, None));
        // Outsiders never allowed even with wildcard rules.
        assert!(!policy.allows(outsider, b, IpProto::Icmp, None));
        assert!(!policy.allows(a, outsider, IpProto::Icmp, None));
    }

    #[test]
    fn evaluates_cidr_and_exit_route_selectors_deny_by_default() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let payload = test_bundle(
            a,
            b,
            vec![
                PolicyRuleSpec {
                    src: vec!["device:arm".to_owned()],
                    dst: vec!["cidr:198.51.100.0/24".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![PortRange::Range { start: 80, end: 80 }],
                },
                PolicyRuleSpec {
                    src: vec!["device:arm".to_owned()],
                    dst: vec!["exit".to_owned()],
                    proto: PolicyProto::Tcp,
                    ports: vec![PortRange::Range {
                        start: 443,
                        end: 443,
                    }],
                },
            ],
        );
        let policy = CompiledPolicy::compile(&payload).unwrap();

        assert!(policy.advertises_ip(&b, "198.51.100.10".parse().unwrap()));
        assert!(!policy.advertises_ip(&a, "198.51.100.10".parse().unwrap()));
        assert!(policy.is_exit_node(&b));
        assert!(!policy.is_exit_node(&a));

        assert!(policy.allows_cidr(a, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(80)));
        assert!(!policy.allows_cidr(a, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(22)));
        assert!(!policy.allows_cidr(b, "198.51.100.10".parse().unwrap(), IpProto::Tcp, Some(80)));

        assert!(policy.allows_exit(a, IpProto::Tcp, Some(443)));
        assert!(!policy.allows_exit(a, IpProto::Tcp, Some(80)));
        assert!(!policy.allows_exit(b, IpProto::Tcp, Some(443)));
    }
}
