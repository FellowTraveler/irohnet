//! Custom iroh [`PathSelector`] that refuses paths routed through the mesh's
//! own virtual TUN subnet(s), preventing tunnel-in-tunnel routing loops.
//!
//! When EasyTier brings up `tun0`/`utun` with e.g. `10.77.0.1/16`, iroh's
//! interface watcher sees that local IP and may advertise it as a direct UDP
//! candidate during NAT traversal. Without this selector, a relayed pair would
//! "upgrade" to a direct path *inside* the mesh TUN, encapsulating QUIC inside
//! TUN inside QUIC.
//!
//! For all non-excluded paths, this preserves iroh's default biased-RTT policy:
//! direct IPv6 (3 ms bias) and IPv4 are primary; relays are backup; switching
//! within the same tier requires at least a 5 ms improvement to avoid flapping.

use std::{net::IpAddr, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use cidr::IpCidr;
use iroh::endpoint::transports::{
    FourTuple, PathSelection, PathSelectionContext, PathSelectionData, PathSelector,
};

const IPV6_RTT_ADVANTAGE: Duration = Duration::from_millis(3);
const RTT_SWITCHING_MIN: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Primary,
    Backup,
}

/// Selects the best iroh path while excluding any IP path whose remote or local
/// address belongs to one of `excluded_cidrs` (mesh virtual subnet, peer subnet
/// routes, and coexisting VPN CIDRs such as Tailscale IPv4/IPv6).
#[derive(Debug, Clone)]
pub struct MeshPathSelector {
    excluded_cidrs: Arc<ArcSwap<Vec<IpCidr>>>,
}

impl Default for MeshPathSelector {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl MeshPathSelector {
    pub fn new(excluded_cidrs: Vec<IpCidr>) -> Self {
        Self {
            excluded_cidrs: Arc::new(ArcSwap::from_pointee(excluded_cidrs)),
        }
    }

    /// Creates a selector backed by a shared hot-swappable CIDR list.
    pub fn from_shared(excluded_cidrs: Arc<ArcSwap<Vec<IpCidr>>>) -> Self {
        Self { excluded_cidrs }
    }

    /// Replaces the active excluded CIDR list atomically.
    pub fn update_excluded_cidrs(&self, next: Vec<IpCidr>) {
        self.excluded_cidrs.store(Arc::new(next));
    }

    fn is_excluded_ip(&self, ip: IpAddr) -> bool {
        let excluded = self.excluded_cidrs.load();
        if excluded.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }
        // Unwrap IPv4-mapped IPv6 addresses (e.g. `::ffff:10.77.0.1`) so they
        // cannot bypass IPv4 CIDR exclusions.
        if let IpAddr::V6(v6) = ip
            && let Some(mapped_v4) = v6.to_ipv4_mapped()
        {
            let v4 = IpAddr::V4(mapped_v4);
            return excluded.iter().any(|cidr| cidr.contains(&v4));
        }
        false
    }

    /// Returns `true` if `path` uses an IP inside an excluded virtual subnet.
    pub fn is_excluded_path(&self, path: &FourTuple) -> bool {
        match path {
            FourTuple::Ip { remote, local } => {
                self.is_excluded_ip(remote.ip())
                    || local.is_some_and(|local_ip| self.is_excluded_ip(local_ip))
            }
            FourTuple::Relay { .. } | FourTuple::Custom { .. } => false,
        }
    }

    fn sort_key(path: &FourTuple, rtt: Duration) -> (Tier, i128) {
        let rtt_ns = rtt.as_nanos() as i128;
        match path {
            FourTuple::Ip { remote, .. } if matches!(remote.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none()) => {
                (
                    Tier::Primary,
                    rtt_ns.saturating_sub(IPV6_RTT_ADVANTAGE.as_nanos() as i128),
                )
            }
            FourTuple::Ip { .. } | FourTuple::Custom { .. } => (Tier::Primary, rtt_ns),
            FourTuple::Relay { .. } => (Tier::Backup, rtt_ns),
        }
    }
}

impl PathSelector for MeshPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let current = ctx.current();
        let mut best: Option<(PathSelectionData<'_>, (Tier, i128))> = None;
        let mut current_key: Option<(Tier, i128)> = None;

        for candidate in ctx.paths() {
            let network_path = candidate.network_path();
            if self.is_excluded_path(network_path) {
                tracing::trace!(%network_path, "skipping iroh path inside mesh virtual subnet");
                continue;
            }
            let Some(stats) = candidate.stats() else {
                continue;
            };
            let key = Self::sort_key(network_path, stats.rtt);

            if Some(network_path) == current && current_key.is_none_or(|c| key < c) {
                current_key = Some(key);
            }
            if best.as_ref().is_none_or(|(_, b)| key < *b) {
                best = Some((candidate, key));
            }
        }

        let mut selection = PathSelection::none();
        let Some((best_candidate, (best_tier, best_rtt))) = best else {
            return selection;
        };

        // If the current path was excluded or has no stats, switch immediately.
        let Some((current_tier, current_rtt)) = current_key else {
            selection.set(&best_candidate);
            return selection;
        };

        if current_tier != best_tier
            || best_rtt + (RTT_SWITCHING_MIN.as_nanos() as i128) <= current_rtt
        {
            selection.set(&best_candidate);
        }
        selection
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use iroh::{RelayUrl, SecretKey};

    use super::*;

    #[test]
    fn excludes_virtual_subnet_remote_and_local_ips() {
        let selector = MeshPathSelector::new(vec!["10.77.0.0/16".parse().unwrap()]);

        let tun_remote = FourTuple::Ip {
            remote: "10.77.0.1:41641".parse::<SocketAddr>().unwrap(),
            local: Some("192.168.78.2".parse().unwrap()),
        };
        assert!(selector.is_excluded_path(&tun_remote));

        let tun_local = FourTuple::Ip {
            remote: "192.168.78.1:41641".parse::<SocketAddr>().unwrap(),
            local: Some("10.77.0.2".parse().unwrap()),
        };
        assert!(selector.is_excluded_path(&tun_local));

        let lan_direct = FourTuple::Ip {
            remote: "192.168.78.1:41641".parse::<SocketAddr>().unwrap(),
            local: Some("192.168.78.2".parse().unwrap()),
        };
        assert!(!selector.is_excluded_path(&lan_direct));

        let relay = FourTuple::Relay {
            url: "https://relay.example.invalid".parse::<RelayUrl>().unwrap(),
            endpoint_id: SecretKey::generate().public(),
        };
        assert!(!selector.is_excluded_path(&relay));

        // IPv4-mapped IPv6 must not bypass IPv4 exclusions.
        let v4_mapped = FourTuple::Ip {
            remote: "[::ffff:10.77.0.1]:41642".parse::<SocketAddr>().unwrap(),
            local: None,
        };
        assert!(selector.is_excluded_path(&v4_mapped));

        // Explicit IPv6 CIDR (e.g. Tailscale fd7a:115c:a1e0::/48) must be excluded.
        let v6_selector = MeshPathSelector::new(vec![
            "10.77.0.0/16".parse().unwrap(),
            "fd7a:115c:a1e0::/48".parse().unwrap(),
        ]);
        let ts_v6 = FourTuple::Ip {
            remote: "[fd7a:115c:a1e0::1234]:41641"
                .parse::<SocketAddr>()
                .unwrap(),
            local: None,
        };
        assert!(v6_selector.is_excluded_path(&ts_v6));
        let public_v6 = FourTuple::Ip {
            remote: "[2001:db8::1]:41642".parse::<SocketAddr>().unwrap(),
            local: None,
        };
        assert!(!v6_selector.is_excluded_path(&public_v6));
    }

    #[test]
    fn sort_key_prefers_direct_over_relay_and_ipv6_over_ipv4() {
        let relay = FourTuple::Relay {
            url: "https://relay.example.invalid".parse::<RelayUrl>().unwrap(),
            endpoint_id: SecretKey::generate().public(),
        };
        let v4 = FourTuple::Ip {
            remote: "192.168.78.1:41641".parse().unwrap(),
            local: None,
        };
        let v6 = FourTuple::Ip {
            remote: "[2001:db8::1]:41641".parse().unwrap(),
            local: None,
        };

        assert!(
            MeshPathSelector::sort_key(&v4, Duration::from_millis(50))
                < MeshPathSelector::sort_key(&relay, Duration::from_millis(1))
        );
        assert!(
            MeshPathSelector::sort_key(&v6, Duration::from_millis(12))
                < MeshPathSelector::sort_key(&v4, Duration::from_millis(10))
        );
    }
}
