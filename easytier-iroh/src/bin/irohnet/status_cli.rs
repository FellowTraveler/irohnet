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
        NodeConfig::from_file(&cfg_path)?
            .status_socket_path
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATUS_SOCKET))
    } else {
        PathBuf::from(DEFAULT_STATUS_SOCKET)
    };

    let snap = query_status(&sock_path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print_human_status(&snap);
    }
    Ok(())
}

fn print_human_status(s: &StatusSnapshot) {
    println!("irohnet {} ({})", s.version, s.mode);
    println!("  hostname:     {}", s.hostname);
    println!("  endpoint_id:  {}", s.endpoint_id);
    println!("  virtual_ipv4: {}", s.virtual_ipv4);
    println!("  uptime:       {}s", s.uptime_secs);
    if let Some(serial) = s.bundle_serial {
        println!(
            "  bundle:       serial {} ({} rules)",
            serial, s.policy_rules
        );
    }
    if let Some(ref dns) = s.dns_listen {
        println!("  mesh_dns:     {} (*.{})", dns, s.dns_tld);
    }
    if !s.advertise_routes.is_empty() {
        println!("  adv_routes:   {}", s.advertise_routes.join(", "));
    }
    if !s.peer_routes.is_empty() {
        println!("  peer_routes:  {}", s.peer_routes.join(", "));
    }
    if s.exit_node {
        println!("  exit_node:    enabled");
    }
    if let Some(ref exit) = s.using_exit_node {
        println!("  using_exit:   {exit}");
    }
    if let Some(ref g) = s.guard {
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
    println!("  peers ({}):", s.peers.len());
    for peer in &s.peers {
        let label = peer.name.as_deref().unwrap_or("-");
        let ip = peer.ipv4.as_deref().unwrap_or("-");
        let short_id = &peer.endpoint_id[..peer.endpoint_id.len().min(10)];
        let addr = peer.remote_addr.as_deref().unwrap_or("-");
        let dgram = peer
            .max_datagram
            .map_or_else(|| "-".to_owned(), |n| format!("{n}B"));
        println!(
            "    {:<14} {:<15} {:<10} {:<12} dgram={:<6} {}",
            label, ip, short_id, peer.path, dgram, addr
        );
    }
}
