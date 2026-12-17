//! Configurable local-network mDNS address lookup for `irohnet`.
//!
//! Uses n0's official [`iroh_mdns_address_lookup::MdnsAddressLookup`] so peers
//! on the same LAN can discover each other's direct UDP addresses even when the
//! upstream internet connection or relay is unreachable.
//!
//! Defaults to [`MdnsMode::Listen`] so roaming devices (laptops) can discover
//! LAN servers without broadcasting their own presence or IP addresses. Home
//! and office servers opt into [`MdnsMode::Advertise`], which publishes ONLY
//! direct non-excluded LAN UDP addresses (never private relay URLs, loopback
//! addresses, or virtual TUN/VPN subnets).

use std::{borrow::Cow, fmt, sync::Arc};

use anyhow::Context as _;
use arc_swap::ArcSwap;
use cidr::IpCidr;
use iroh::{Endpoint, TransportAddr, address_lookup::AddrFilter};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use serde::{Deserialize, Serialize};

/// Dedicated mDNS service label (`_irohnet._udp.local`) so irohnet nodes do
/// not churn on unrelated iroh applications sharing the same LAN.
pub const MDNS_SERVICE_NAME: &str = "irohnet";

/// Local-network mDNS discovery mode configured in `node.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MdnsMode {
    /// Disable mDNS completely (no multicast sockets). Always enforced when
    /// `relay_only = true`.
    Off,
    /// Listen for LAN peers advertising over mDNS without broadcasting this
    /// node's own endpoint ID or IP addresses (default).
    #[default]
    Listen,
    /// Listen and advertise this node's direct non-excluded LAN UDP addresses
    /// over mDNS (recommended for home/office servers).
    Advertise,
}

impl fmt::Display for MdnsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Off => "off",
            Self::Listen => "listen",
            Self::Advertise => "advertise",
        };
        f.write_str(label)
    }
}

/// Builds an [`AddrFilter`] for mDNS publication that strips relay URLs,
/// loopback/unspecified sockets, and any IP inside `excluded_cidrs` (virtual
/// TUN subnet, peer subnet routes, and coexisting VPN CIDRs).
pub fn build_mdns_addr_filter(excluded_cidrs: Arc<ArcSwap<Vec<IpCidr>>>) -> AddrFilter {
    AddrFilter::new(move |addrs: &Vec<TransportAddr>| {
        let excluded = excluded_cidrs.load();
        let filtered = addrs
            .iter()
            .filter(|addr| is_allowed_mdns_addr(addr, &excluded))
            .cloned()
            .collect();
        Cow::Owned(filtered)
    })
}

fn is_allowed_mdns_addr(addr: &TransportAddr, excluded: &[IpCidr]) -> bool {
    let TransportAddr::Ip(sock) = addr else {
        return false;
    };
    let ip = sock.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    !excluded.iter().any(|cidr| cidr.contains(&ip))
}

/// Attaches [`MdnsAddressLookup`] to `endpoint` according to `mode`.
///
/// In [`MdnsMode::Listen`] (the default), a host that forbids multicast sockets
/// logs a warning and continues without LAN discovery so the mesh daemon still
/// comes up over relays. In [`MdnsMode::Advertise`], multicast setup failures
/// return an error so server operators do not silently run unadvertised.
pub fn attach_mdns_lookup(
    endpoint: &Endpoint,
    mode: MdnsMode,
    excluded_cidrs: Arc<ArcSwap<Vec<IpCidr>>>,
) -> anyhow::Result<()> {
    if mode == MdnsMode::Off {
        return Ok(());
    }
    let advertise = mode == MdnsMode::Advertise;
    let filter = build_mdns_addr_filter(excluded_cidrs);
    let build_res = MdnsAddressLookup::builder()
        .advertise(advertise)
        .service_name(MDNS_SERVICE_NAME)
        .addr_filter(filter)
        .build(endpoint.id());

    match build_res {
        Ok(mdns) => {
            let services = endpoint
                .address_lookup()
                .context("iroh endpoint closed before attaching mDNS address lookup")?;
            services.add(mdns);
            tracing::info!(
                mode = %mode,
                service = MDNS_SERVICE_NAME,
                "mDNS address lookup attached"
            );
            Ok(())
        }
        Err(err) if mode == MdnsMode::Listen => {
            tracing::warn!(
                %err,
                "mDNS listen unavailable on this host; continuing without LAN discovery"
            );
            Ok(())
        }
        Err(err) => Err(anyhow::Error::new(err))
            .context("failed to start mDNS advertisement on local network"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use iroh::RelayUrl;

    use super::*;

    #[derive(Debug, Deserialize, Serialize)]
    struct Wrapper {
        #[serde(default)]
        mdns: MdnsMode,
    }

    #[test]
    fn mdns_mode_defaults_to_listen_and_round_trips() {
        let default_cfg: Wrapper = toml::from_str("").unwrap();
        assert_eq!(default_cfg.mdns, MdnsMode::Listen);
        assert_eq!(MdnsMode::Off.to_string(), "off");
        assert_eq!(MdnsMode::Listen.to_string(), "listen");
        assert_eq!(MdnsMode::Advertise.to_string(), "advertise");

        for (raw, expected) in [
            ("mdns = \"off\"", MdnsMode::Off),
            ("mdns = \"listen\"", MdnsMode::Listen),
            ("mdns = \"advertise\"", MdnsMode::Advertise),
        ] {
            let parsed: Wrapper = toml::from_str(raw).unwrap();
            assert_eq!(parsed.mdns, expected);
        }

        assert!(toml::from_str::<Wrapper>("mdns = \"broadcast\"").is_err());
    }

    #[test]
    fn addr_filter_strips_relays_loopback_and_excluded_cidrs() {
        let excluded = Arc::new(ArcSwap::from_pointee(vec![
            "10.77.0.0/16".parse::<IpCidr>().unwrap(),
            "100.64.0.0/10".parse::<IpCidr>().unwrap(),
        ]));
        let filter = build_mdns_addr_filter(excluded.clone());

        let lan_v4: SocketAddr = "192.168.1.42:51820".parse().unwrap();
        let lan_v6: SocketAddr = "[fd00::42]:51820".parse().unwrap();
        let relay: RelayUrl = "https://relay.example.invalid/".parse().unwrap();

        let input = vec![
            TransportAddr::Relay(relay),
            TransportAddr::Ip("127.0.0.1:51820".parse().unwrap()),
            TransportAddr::Ip("[::1]:51820".parse().unwrap()),
            TransportAddr::Ip("0.0.0.0:51820".parse().unwrap()),
            TransportAddr::Ip("10.77.0.1:51820".parse().unwrap()),
            TransportAddr::Ip("100.64.1.9:51820".parse().unwrap()),
            TransportAddr::Ip(lan_v4),
            TransportAddr::Ip(lan_v6),
        ];

        let out = filter.apply(&input);
        assert_eq!(
            out.as_ref(),
            &vec![TransportAddr::Ip(lan_v4), TransportAddr::Ip(lan_v6)]
        );

        // Live ArcSwap updates immediately take effect on subsequent publications.
        excluded.store(Arc::new(vec![
            "10.77.0.0/16".parse::<IpCidr>().unwrap(),
            "192.168.1.0/24".parse::<IpCidr>().unwrap(),
        ]));
        let out_after = filter.apply(&input);
        assert_eq!(
            out_after.as_ref(),
            &vec![
                TransportAddr::Ip("100.64.1.9:51820".parse().unwrap()),
                TransportAddr::Ip(lan_v6),
            ]
        );
    }

    #[test]
    fn node_config_validates_mdns_and_coerces_off_in_relay_only_mode() {
        use crate::config::NodeConfig;
        use iroh::SecretKey;

        let base = r#"
hostname = "laptop"
virtual_ipv4 = "10.77.0.1/16"
key_path = "/tmp/test-device.key"
relay_urls = ["https://relay.example.invalid/"]
"#;

        // Default is Listen.
        let cfg = NodeConfig::from_toml_str(base).unwrap();
        assert_eq!(cfg.mdns, MdnsMode::Listen);
        let ep_cfg = cfg.to_endpoint_config(SecretKey::generate()).unwrap();
        assert_eq!(ep_cfg.mdns, MdnsMode::Listen);

        // Explicit Advertise propagates to endpoint config.
        let adv = NodeConfig::from_toml_str(&format!("{base}\nmdns = \"advertise\"\n")).unwrap();
        assert_eq!(adv.mdns, MdnsMode::Advertise);
        assert_eq!(
            adv.to_endpoint_config(SecretKey::generate()).unwrap().mdns,
            MdnsMode::Advertise
        );

        // relay_only = true with default mdns coerces to MdnsMode::Off.
        let relay_only =
            NodeConfig::from_toml_str(&format!("{base}\nrelay_only = true\n")).unwrap();
        assert_eq!(
            relay_only
                .to_endpoint_config(SecretKey::generate())
                .unwrap()
                .mdns,
            MdnsMode::Off
        );

        // relay_only = true + mdns = "advertise" is rejected at validation time.
        let bad = NodeConfig::from_toml_str(&format!(
            "{base}\nrelay_only = true\nmdns = \"advertise\"\n"
        ));
        assert!(bad.is_err());
    }

    #[tokio::test]
    async fn endpoint_binds_with_mdns_listen_and_advertise_modes() {
        use crate::endpoint::{IrohEndpoint, IrohEndpointConfig};
        use iroh::SecretKey;

        for mode in [MdnsMode::Listen, MdnsMode::Advertise] {
            let ep = IrohEndpoint::bind(IrohEndpointConfig {
                secret_key: SecretKey::generate(),
                relay_urls: Vec::new(),
                peers: Vec::new(),
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                disable_ip_transports: false,
                require_relay_v3: false,
                relay_auth_token: None,
                excluded_cidrs: vec!["10.77.0.0/16".parse().unwrap()],
                mdns: mode,
                extra_alpns: Vec::new(),
            })
            .await
            .unwrap();
            // MemoryLookup is always attached; Advertise guarantees mDNS is attached too.
            let lookup_count = ep.endpoint().address_lookup().unwrap().len();
            if mode == MdnsMode::Advertise {
                assert!(lookup_count >= 2);
            } else {
                assert!(!ep.endpoint().address_lookup().unwrap().is_empty());
            }
            ep.close().await;
        }
    }
}
