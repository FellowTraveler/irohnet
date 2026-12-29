//! Mesh DNS helper subcommands (`irohnet dns resolver-config`).
//!
//! Never modifies `/etc/resolver` directly; prints exact copy-pasteable files
//! and commands for the operator to review and run explicitly.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Result, ensure};
use clap::Subcommand;
use easytier_iroh::{
    bundle::BundleStore,
    config::NodeConfig,
    dns::{DEFAULT_DNS_PORT, DEFAULT_DNS_TLD, validate_dns_tld},
};

#[derive(Subcommand, Debug)]
pub enum DnsCommand {
    /// Print the macOS /etc/resolver/<tld> file contents and install/uninstall commands.
    ResolverConfig {
        /// Optional node.toml to read dns_listen_addr and dns_tld from.
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        /// Override DNS listen address (default: 127.0.0.1:10053).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Override mesh TLD (default: mesh).
        #[arg(long)]
        tld: Option<String>,
    },
}

pub fn run_dns_command(cmd: DnsCommand) -> Result<()> {
    match cmd {
        DnsCommand::ResolverConfig {
            config,
            listen,
            tld,
        } => {
            let (cfg_listen, cfg_tld) = if let Some(ref path) = config {
                let cfg = NodeConfig::from_file(path)?;
                if listen.is_none() && cfg.dns_listen_addr.is_none() {
                    anyhow::bail!(
                        "mesh DNS is disabled in {} (dns_listen_addr is unset; set dns_listen_addr = \"127.0.0.1:{DEFAULT_DNS_PORT}\" or pass --listen)",
                        path.display()
                    );
                }
                let bundle_net = if cfg.dns_tld.is_none()
                    && let (Some(pk), Some(bp)) = (cfg.admin_pubkey, cfg.bundle_path.as_deref())
                {
                    BundleStore::inspect(pk, bp, cfg.serial_state_path.as_deref())
                        .ok()
                        .map(|b| b.payload().network_name.clone())
                } else {
                    None
                };
                let resolved_tld = cfg.effective_dns_tld(bundle_net.as_deref());
                (cfg.dns_listen_addr, Some(resolved_tld))
            } else {
                (None, None)
            };

            let addr = listen
                .or(cfg_listen)
                .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], DEFAULT_DNS_PORT)));
            let tld = tld
                .or(cfg_tld)
                .unwrap_or_else(|| DEFAULT_DNS_TLD.to_owned());

            ensure!(
                addr.ip().is_loopback(),
                "resolver address {addr} must be a loopback address"
            );
            ensure!(
                addr.port() != 0,
                "resolver port must be non-zero (got {addr})"
            );
            validate_dns_tld(&tld)?;

            let resolver_path = format!("/etc/resolver/{tld}");
            println!("# macOS file: {resolver_path}");
            println!("nameserver {}", addr.ip());
            println!("port {}", addr.port());
            println!();
            println!("# Install on macOS (routes only *.{tld} queries; Tailscale is untouched):");
            println!("sudo mkdir -p /etc/resolver");
            println!(
                "printf 'nameserver {}\\nport {}\\n' | sudo tee {resolver_path} >/dev/null && sudo chmod 0644 {resolver_path}",
                addr.ip(),
                addr.port()
            );
            println!();
            println!("# Verify on macOS:");
            println!("scutil --dns | grep -A4 'domain   : {tld}'");
            println!("dscacheutil -q host -a name <device>.{tld}");
            println!();
            println!("# Uninstall on macOS:");
            println!("sudo rm -f {resolver_path}");
            println!();
            println!(
                "# Linux (systemd-resolved 258+ — interface-independent dns-delegate drop-in):"
            );
            println!("sudo mkdir -p /etc/systemd/dns-delegate.d");
            println!(
                "printf '[Delegate]\\nDNS={}:{}\\nDomains=~{tld}\\n' | sudo tee /etc/systemd/dns-delegate.d/irohnet-{tld}.dns-delegate >/dev/null",
                addr.ip(),
                addr.port()
            );
            println!("sudo systemctl reload-or-restart systemd-resolved");
            println!("resolvectl query <device>.{tld}");
            println!();
            println!(
                "# Linux (older systemd < 258 fallback — per-link on the irohnet TUN interface):"
            );
            println!("sudo resolvectl dns <tun> {}:{}", addr.ip(), addr.port());
            println!("sudo resolvectl domain <tun> '~{tld}'");
            println!();
            println!(
                "# Windows (PowerShell as Administrator — NRPT split-DNS uses port 53 on your local TUN IP):"
            );
            println!("# Set dns_listen_addr = \"<your_mesh_ipv4>:53\" in node.toml, then run:");
            println!(
                "Add-DnsClientNrptRule -Namespace \".{tld}\" -NameServers \"<your_mesh_ipv4>\""
            );
            println!("Resolve-DnsName <device>.{tld}");
            Ok(())
        }
    }
}
