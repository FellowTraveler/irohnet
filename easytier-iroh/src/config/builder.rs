//! Builders translating validated [`NodeConfig`] into [`IrohEndpointConfig`] and locked-down EasyTier [`TomlConfig`].

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
};

use anyhow::{Context as _, ensure};
use cidr::{IpCidr, Ipv4Cidr, Ipv4Inet};
use easytier_core::config::toml::{ConfigLoader as _, NetworkIdentity, PeerConfig, TomlConfig};
use easytier_proto::common::CompressionAlgoPb;
use iroh::{EndpointId, RelayUrl, SecretKey};

use super::{NodeConfig, NodePeerConfig, ResolvedBundleConfig};
use crate::{
    BUNDLE_ALPN,
    bundle::SignedBundle,
    endpoint::{IrohEndpointConfig, PeerHint},
    endpoint_url,
    mdns::MdnsMode,
    policy::CompiledPolicy,
};

impl NodeConfig {
    /// Builds [`IrohEndpointConfig`] for static (M2/M3) mode.
    pub fn to_endpoint_config(&self, secret_key: SecretKey) -> anyhow::Result<IrohEndpointConfig> {
        let virtual_ipv4 = self
            .virtual_ipv4
            .ok_or_else(|| anyhow::anyhow!("static NodeConfig missing virtual_ipv4"))?;
        Ok(self.build_endpoint_config(
            secret_key,
            virtual_ipv4.network(),
            &[],
            &self.relay_urls,
            &self.peers,
            Vec::new(),
        ))
    }

    /// Builds [`IrohEndpointConfig`] for M4 signed-bundle mode (registers [`BUNDLE_ALPN`]).
    pub fn to_bundle_endpoint_config(
        &self,
        secret_key: SecretKey,
        resolved: &ResolvedBundleConfig,
    ) -> IrohEndpointConfig {
        let mut extra_excluded = resolved.peer_routes.clone();
        // Exclude custom scoped exit routes (> /1) so iroh does not loop underlay traffic
        // into the exit TUN route.
        for &cidr in &resolved.exit_routes {
            if cidr.network_length() > 1 && !extra_excluded.contains(&cidr) {
                extra_excluded.push(cidr);
            }
        }
        self.build_endpoint_config(
            secret_key,
            resolved.virtual_ipv4.network(),
            &extra_excluded,
            &resolved.relay_urls,
            &resolved.peers,
            vec![BUNDLE_ALPN.to_vec()],
        )
    }

    fn build_endpoint_config(
        &self,
        secret_key: SecretKey,
        virtual_subnet: Ipv4Cidr,
        peer_routes: &[Ipv4Cidr],
        relay_urls: &[RelayUrl],
        peers: &[NodePeerConfig],
        extra_alpns: Vec<Vec<u8>>,
    ) -> IrohEndpointConfig {
        let mut excluded: Vec<IpCidr> =
            Vec::with_capacity(1 + peer_routes.len() + self.exclude_cidrs.len());
        excluded.push(IpCidr::V4(virtual_subnet));
        for &cidr in peer_routes {
            let ip_cidr = IpCidr::V4(cidr);
            if !excluded.contains(&ip_cidr) {
                excluded.push(ip_cidr);
            }
        }
        for &cidr in &self.exclude_cidrs {
            if !excluded.contains(&cidr) {
                excluded.push(cidr);
            }
        }
        IrohEndpointConfig {
            secret_key,
            relay_urls: relay_urls.to_vec(),
            peers: peers
                .iter()
                .map(|peer| PeerHint {
                    id: peer.endpoint_id,
                    direct_addrs: peer.direct_addrs.clone(),
                })
                .collect(),
            bind_addr: self.bind_addr,
            disable_ip_transports: self.relay_only,
            require_relay_v3: self.require_relay_v3,
            relay_auth_token: self.relay_auth_token.clone(),
            excluded_cidrs: excluded,
            mdns: if self.relay_only {
                MdnsMode::Off
            } else {
                self.mdns
            },
            extra_alpns,
        }
    }

    /// Generates the locked-down EasyTier [`TomlConfig`] for static (M2/M3) mode.
    pub fn to_easytier_config(&self, local_id: EndpointId) -> anyhow::Result<TomlConfig> {
        let virtual_ipv4 = self
            .virtual_ipv4
            .ok_or_else(|| anyhow::anyhow!("static NodeConfig missing virtual_ipv4"))?;
        self.build_easytier_config(
            local_id,
            &self.hostname,
            virtual_ipv4,
            &self.network_name,
            &self.peers,
        )
    }

    /// Generates the locked-down EasyTier [`TomlConfig`] for M4/M6 signed-bundle mode.
    pub fn to_bundle_easytier_config(
        &self,
        local_id: EndpointId,
        resolved: &ResolvedBundleConfig,
    ) -> anyhow::Result<TomlConfig> {
        let config = self.build_easytier_config(
            local_id,
            &resolved.hostname,
            resolved.virtual_ipv4,
            &resolved.network_name,
            &resolved.dial_peers,
        )?;
        for &cidr in &resolved.advertise_routes {
            config
                .add_proxy_cidr(cidr, None)
                .with_context(|| format!("failed to register advertise_route {cidr}"))?;
        }
        // Restrict OS route installation strictly to signed peer subnet routes +
        // configured exit routes so rogue OSPF advertisements cannot add routes.
        let mut manual_routes = resolved.peer_routes.clone();
        for &cidr in &resolved.exit_routes {
            if !manual_routes.contains(&cidr) {
                manual_routes.push(cidr);
            }
        }
        config.set_routes(Some(manual_routes));

        if let Some(exit_ip) = resolved.exit_node_ip {
            config.set_exit_nodes(vec![IpAddr::V4(exit_ip)]);
        }

        let mut flags = config.get_flags();
        flags.enable_exit_node = resolved.enable_exit_node;
        flags.use_smoltcp = !resolved.advertise_routes.is_empty() || resolved.enable_exit_node;
        config.set_flags(flags);

        Ok(config)
    }

    fn build_easytier_config(
        &self,
        local_id: EndpointId,
        hostname: &str,
        virtual_ipv4: Ipv4Inet,
        network_name: &str,
        peers_list: &[NodePeerConfig],
    ) -> anyhow::Result<TomlConfig> {
        let config = TomlConfig::default();
        config.set_inst_name(hostname.to_owned());
        config.set_hostname(Some(hostname.to_owned()));
        config.set_ipv4(Some(virtual_ipv4));
        config.set_dhcp(false);
        config.set_dhcpv6(false);
        config.set_listeners(vec![endpoint_url(local_id)?]);
        // Block rogue OSPF OS route injection in both static and bundle modes
        // (bundle mode overrides this with signed peer/exit routes).
        config.set_routes(Some(Vec::new()));
        config.set_stun_servers(Some(Vec::new()));
        config.set_stun_servers_v6(Some(Vec::new()));
        config.set_tcp_stun_servers(Some(Vec::new()));
        config.set_network_identity(NetworkIdentity::new(network_name.to_owned(), String::new()));

        let mut seen = BTreeSet::new();
        let mut peers = Vec::new();
        for peer in peers_list {
            if peer.endpoint_id != local_id && seen.insert(peer.endpoint_id) {
                peers.push(PeerConfig {
                    uri: endpoint_url(peer.endpoint_id)?,
                    peer_public_key: None,
                });
            }
        }
        config.set_peers(peers);

        let mut flags = config.get_flags();
        flags.mtu = self.mtu;
        flags.no_tun = self.no_tun;
        flags.dev_name = self.effective_dev_name().unwrap_or_default();
        flags.enable_encryption = false;
        flags.private_mode = true;
        flags.data_compress_algo = CompressionAlgoPb::None as i32;
        flags.enable_ipv6 = false;
        flags.disable_p2p = true;
        flags.disable_udp_hole_punching = true;
        flags.disable_tcp_hole_punching = true;
        flags.disable_upnp = true;
        flags.p2p_only = true;
        flags.disable_relay_data = true;
        flags.relay_network_whitelist = String::new();
        flags.relay_all_peer_rpc = false;
        flags.accept_dns = false;
        flags.enable_kcp_proxy = false;
        flags.disable_kcp_input = true;
        flags.disable_relay_kcp = true;
        flags.enable_quic_proxy = false;
        flags.disable_quic_input = true;
        flags.disable_relay_quic = true;
        config.set_flags(flags);

        Ok(config)
    }

    /// Resolves authoritative bundle settings for `local_id`, excluding any
    /// co-hosted sibling `EndpointId`s from outbound peer dials and peer routes.
    pub fn resolve_with_bundle_excluding(
        &self,
        local_id: EndpointId,
        bundle: &SignedBundle,
        exclude_peers: &[EndpointId],
        check_dns_addr: bool,
    ) -> anyhow::Result<ResolvedBundleConfig> {
        let payload = bundle.payload();
        let Some(local_dev) = payload.device_by_id(&local_id) else {
            anyhow::bail!(
                "local endpoint ID {local_id} is not enrolled in signed bundle serial {}",
                bundle.serial()
            );
        };
        ensure!(
            !self.relay_only || !payload.relay_urls.is_empty(),
            "relay_only = true requires at least one relay_url in the signed bundle"
        );
        ensure!(
            !self.require_relay_v3 || !payload.relay_urls.is_empty(),
            "require_relay_v3 = true requires at least one relay_url in the signed bundle"
        );

        let virtual_ipv4 = Ipv4Inet::new(local_dev.ipv4, payload.subnet.network_length())
            .context("failed to build virtual_ipv4 from bundle")?;
        if check_dns_addr && let Some(dns_addr) = self.dns_listen_addr {
            ensure!(
                dns_addr.ip().is_loopback() || dns_addr.ip() == IpAddr::V4(local_dev.ipv4),
                "dns_listen_addr {dns_addr} must be loopback or this node's bundle virtual_ipv4 ({})",
                local_dev.ipv4
            );
        }
        let is_remote = |id: EndpointId| id != local_id && !exclude_peers.contains(&id);
        let compiled = CompiledPolicy::compile(payload)?;
        let permitted_ids = compiled.policy_peers(local_id);
        let peers: Vec<NodePeerConfig> = payload
            .devices
            .iter()
            .filter(|dev| is_remote(dev.endpoint_id))
            .map(|dev| NodePeerConfig {
                name: dev.name.clone(),
                endpoint_id: dev.endpoint_id,
                direct_addrs: dev.direct_addrs.clone(),
            })
            .collect();
        let policy_peers: Vec<NodePeerConfig> = peers
            .iter()
            .filter(|peer| permitted_ids.contains(&peer.endpoint_id))
            .cloned()
            .collect();
        let lazy_active = self
            .tunnel_mode
            .is_lazy_for(policy_peers.len(), self.max_inactive_tunnels);
        let dial_peers = if lazy_active {
            Vec::new()
        } else {
            policy_peers.clone()
        };

        let peer_routes = if self.accept_routes {
            payload
                .devices
                .iter()
                .filter(|dev| is_remote(dev.endpoint_id))
                .flat_map(|dev| dev.advertise_routes.iter().copied())
                .collect()
        } else {
            Vec::new()
        };

        let (exit_node_id, exit_node_ip, exit_routes) =
            self.resolve_exit_routes(local_id, bundle, &peer_routes)?;

        let dns_tld = self.effective_dns_tld(Some(&payload.network_name));
        Ok(ResolvedBundleConfig {
            hostname: local_dev.name.clone(),
            virtual_ipv4,
            network_name: payload.network_name.clone(),
            dns_tld,
            relay_urls: payload.relay_urls.clone(),
            peers,
            policy_peers,
            dial_peers,
            lazy_active,
            advertise_routes: local_dev.advertise_routes.clone(),
            peer_routes,
            enable_exit_node: local_dev.exit_node,
            exit_node_id,
            exit_node_ip,
            exit_routes,
        })
    }

    pub(super) fn resolve_exit_routes(
        &self,
        local_id: EndpointId,
        bundle: &SignedBundle,
        peer_routes: &[Ipv4Cidr],
    ) -> anyhow::Result<(Option<EndpointId>, Option<Ipv4Addr>, Vec<Ipv4Cidr>)> {
        let payload = bundle.payload();
        if let Some(ref exit_name) = self.use_exit_node {
            let Some(exit_dev) = payload.device_by_name(exit_name) else {
                anyhow::bail!(
                    "use_exit_node {exit_name:?} not found in signed bundle serial {}",
                    bundle.serial()
                );
            };
            ensure!(
                exit_dev.endpoint_id != local_id,
                "use_exit_node {exit_name:?} cannot refer to the local device"
            );
            ensure!(
                exit_dev.exit_node,
                "device {exit_name:?} is not authorized as an exit_node in signed bundle serial {}",
                bundle.serial()
            );
            ensure!(
                !self.exit_routes.is_empty(),
                "use_exit_node requires explicit non-underlay exit_routes (default 0.0.0.0/1 + 128.0.0.0/1 full-tunnel capture is disabled until underlay socket binding is implemented)"
            );
            for &cidr in &self.exit_routes {
                ensure!(
                    cidr.network_length() > 1,
                    "exit_route {cidr} is too broad (prefix length must be >= 2 so iroh underlay sockets are not blackholed)"
                );
                ensure!(
                    !cidrs_overlap_v4(cidr, payload.subnet),
                    "exit_route {cidr} overlaps mesh subnet {}",
                    payload.subnet
                );
                ensure!(
                    !peer_routes.iter().any(|&pr| cidrs_overlap_v4(cidr, pr)),
                    "exit_route {cidr} overlaps an advertised peer subnet route"
                );
            }
            Ok((
                Some(exit_dev.endpoint_id),
                Some(exit_dev.ipv4),
                self.exit_routes.clone(),
            ))
        } else {
            ensure!(
                self.exit_routes.is_empty(),
                "exit_routes cannot be set without use_exit_node"
            );
            Ok((None, None, Vec::new()))
        }
    }
}

fn cidrs_overlap_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}
