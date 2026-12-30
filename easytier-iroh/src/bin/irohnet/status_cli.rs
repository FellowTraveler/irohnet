//! Live daemon status command (`irohnet status` / `meshctl status`).

use std::path::PathBuf;

use easytier_iroh::{
    config::NodeConfig,
    status::{DEFAULT_STATUS_SOCKET, StatusSnapshot, query_status},
};

pub async fn cmd_status(
    config: Option<PathBuf>,
    socket: Option<PathBuf>,
    json: bool,
) -> anyhow::Result<()> {
    let sock_path = if let Some(path) = socket {
        path
    } else if let Some(cfg_path) = config {
        let cfg = NodeConfig::from_file(&cfg_path)?;
        cfg.status_socket_path.ok_or_else(|| {
            anyhow::anyhow!(
                "status_socket_path is not set in {} (add status_socket_path = {:?} or pass --socket)",
                cfg_path.display(),
                DEFAULT_STATUS_SOCKET
            )
        })?
    } else {
        let primary = PathBuf::from(DEFAULT_STATUS_SOCKET);
        if primary.exists() {
            primary
        } else if cfg!(target_os = "linux") && PathBuf::from("/run/irohnet/status.sock").exists() {
            PathBuf::from("/run/irohnet/status.sock")
        } else if cfg!(target_os = "linux") && PathBuf::from("/var/run/irohnet.sock").exists() {
            PathBuf::from("/var/run/irohnet.sock")
        } else {
            primary
        }
    };

    let snap = query_status(&sock_path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print_human_status(&snap);
    }
    Ok(())
}

fn sanitize_terminal(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn print_human_status(s: &StatusSnapshot) {
    println!(
        "irohnet {} ({})",
        sanitize_terminal(&s.version),
        sanitize_terminal(&s.mode)
    );
    println!("  hostname:     {}", sanitize_terminal(&s.hostname));
    println!("  endpoint_id:  {}", sanitize_terminal(&s.endpoint_id));
    println!("  virtual_ipv4: {}", sanitize_terminal(&s.virtual_ipv4));
    println!("  uptime:       {}s", s.uptime_secs);
    if let Some(serial) = s.bundle_serial {
        println!(
            "  bundle:       serial {} ({} rules)",
            serial, s.policy_rules
        );
    }
    if let Some(ref dns) = s.dns_listen {
        println!(
            "  mesh_dns:     {} (*.{})",
            sanitize_terminal(dns),
            sanitize_terminal(&s.dns_tld)
        );
    }
    if !s.advertise_routes.is_empty() {
        let joined: Vec<String> = s
            .advertise_routes
            .iter()
            .map(|r| sanitize_terminal(r))
            .collect();
        println!("  adv_routes:   {}", joined.join(", "));
    }
    if !s.peer_routes.is_empty() {
        let joined: Vec<String> = s.peer_routes.iter().map(|r| sanitize_terminal(r)).collect();
        println!("  peer_routes:  {}", joined.join(", "));
    }
    if s.exit_node {
        println!("  exit_node:    enabled");
    }
    if let Some(ref exit) = s.using_exit_node {
        println!("  using_exit:   {}", sanitize_terminal(exit));
    }
    if let Some(ref g) = s.guard {
        if g.local_multicast_egress > 0 {
            println!(
                "  guard:        allowed(data={}, ctrl={}) dropped(total={}, policy={}, spoof={}, mcast={}, flags={}, frag={}, type={})",
                g.allowed_data,
                g.allowed_control,
                g.total_dropped,
                g.policy_denied,
                g.address_spoof,
                g.local_multicast_egress,
                g.forbidden_flags,
                g.fragmented_ip,
                g.disallowed_packet_type,
            );
        } else {
            println!(
                "  guard:        allowed(data={}, ctrl={}) dropped(total={}, policy={}, spoof={}, flags={}, frag={}, type={})",
                g.allowed_data,
                g.allowed_control,
                g.total_dropped,
                g.policy_denied,
                g.address_spoof,
                g.forbidden_flags,
                g.fragmented_ip,
                g.disallowed_packet_type,
            );
        }
    }
    if !s.extra_identities.is_empty() {
        println!("  extra_identities ({}):", s.extra_identities.len());
        for id in &s.extra_identities {
            let short_id: String = id
                .endpoint_id
                .chars()
                .filter(|c| !c.is_control())
                .take(10)
                .collect();
            println!(
                "    {:<18} {:<18} {} peers={}",
                sanitize_terminal(&id.hostname),
                sanitize_terminal(&id.virtual_ipv4),
                short_id,
                id.connected_peers
            );
        }
    }
    println!("  peers ({}):", s.peers.len());
    for peer in &s.peers {
        let label = sanitize_terminal(peer.name.as_deref().unwrap_or("-"));
        let ip = sanitize_terminal(peer.ipv4.as_deref().unwrap_or("-"));
        let short_id: String = peer
            .endpoint_id
            .chars()
            .filter(|c| !c.is_control())
            .take(10)
            .collect();
        let addr = sanitize_terminal(peer.remote_addr.as_deref().unwrap_or("-"));
        let path = sanitize_terminal(&peer.path);
        let dgram = peer
            .max_datagram
            .map_or_else(|| "-".to_owned(), |n| format!("{n}B"));
        println!(
            "    {:<14} {:<15} {:<10} {:<12} dgram={:<6} {}",
            label, ip, short_id, path, dgram, addr
        );
    }
}
