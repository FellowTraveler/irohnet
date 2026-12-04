//! Mesh DNS helper subcommands (`irohnet dns resolver-config`).
//!
//! Never modifies `/etc/resolver` directly; prints exact copy-pasteable files
//! and commands for the operator to review and run explicitly.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{Result, ensure};
use clap::Subcommand;
use easytier_iroh::{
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
            let (cfg_listen, cfg_tld) = if let Some(path) = config {
                let cfg = NodeConfig::from_file(&path)?;
                (cfg.dns_listen_addr, Some(cfg.dns_tld))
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
            println!("# File: {resolver_path}");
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
            println!("# Verify:");
            println!("scutil --dns | grep -A4 'domain   : {tld}'");
            println!("dscacheutil -q host -a name <device>.{tld}");
            println!();
            println!("# Uninstall:");
            println!("sudo rm -f {resolver_path}");
            Ok(())
        }
    }
}
