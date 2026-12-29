//! Admin bundle subcommands (`irohnet bundle {keygen,sign,verify,show}`).

use std::path::PathBuf;

use anyhow::Context as _;
use clap::Subcommand;
use easytier_iroh::{
    bundle::{BundlePayload, MAX_BUNDLE_BYTES, SignedBundle},
    bundle_store::{atomic_write, read_bounded_file},
    key_store::{init_key, load_and_lock},
};
use iroh::PublicKey;

#[derive(Subcommand, Debug)]
pub enum BundleCommand {
    /// Generate a 0600 offline admin signing keypair and print its public key.
    Keygen {
        /// Output path for the 0600 admin secret key (sibling .pub file also written).
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Sign a bundle payload TOML with the offline admin secret key.
    Sign {
        /// Path to the 0600 admin secret key.
        #[arg(long)]
        admin_key: PathBuf,
        /// Input unsigned bundle payload TOML file.
        #[arg(long = "in", short = 'i')]
        input: PathBuf,
        /// Output signed bundle file.
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Verify a signed bundle against the pinned admin public key.
    Verify {
        /// Admin public key (64-char hex/z32 or path to a .pub file).
        #[arg(long)]
        admin_pubkey: String,
        /// Input signed bundle file.
        #[arg(long = "in", short = 'i')]
        input: PathBuf,
    },
    /// Display the contents of a signed bundle (verifies if --admin-pubkey is given).
    Show {
        /// Input signed bundle file.
        #[arg(long = "in", short = 'i')]
        input: PathBuf,
        /// Optional admin public key (64-char hex/z32 or path to a .pub file).
        #[arg(long)]
        admin_pubkey: Option<String>,
    },
}

pub fn run_bundle_command(cmd: BundleCommand) -> anyhow::Result<()> {
    match cmd {
        BundleCommand::Keygen { out } => {
            let pubkey = init_key(&out)?;
            let pub_path = easytier_iroh::key_store::public_id_path(&out);
            println!("admin_pubkey: {pubkey}");
            println!("key_path:     {}", out.display());
            println!("pub_path:     {}", pub_path.display());
            Ok(())
        }
        BundleCommand::Sign {
            admin_key,
            input,
            out,
        } => {
            let key = load_and_lock(&admin_key)?;
            let raw_bytes = read_bounded_file(&input, MAX_BUNDLE_BYTES)?;
            let raw = String::from_utf8(raw_bytes)
                .with_context(|| format!("{} is not valid UTF-8", input.display()))?;
            let payload = BundlePayload::from_toml_str(&raw)?;
            let signed = SignedBundle::sign(&payload, key.secret_key())?;
            atomic_write(&out, signed.raw_bytes())
                .with_context(|| format!("failed to write {}", out.display()))?;
            println!("signed:       {}", out.display());
            println!("admin_pubkey: {}", key.endpoint_id());
            println!("serial:       {}", payload.serial);
            println!("devices:      {}", payload.devices.len());
            println!("rules:        {}", payload.policy.rules.len());
            if !payload.dns.delegations.is_empty() {
                println!("delegations:  {}", payload.dns.delegations.len());
            }
            Ok(())
        }
        BundleCommand::Verify {
            admin_pubkey,
            input,
        } => {
            let pk = parse_pubkey_arg(&admin_pubkey)?;
            let raw = read_bounded_file(&input, MAX_BUNDLE_BYTES)?;
            let verified = SignedBundle::verify_bytes(&raw, &pk)?;
            print_bundle_summary("VERIFIED", verified.payload());
            Ok(())
        }
        BundleCommand::Show {
            input,
            admin_pubkey,
        } => {
            let raw = read_bounded_file(&input, MAX_BUNDLE_BYTES)?;
            if let Some(arg) = admin_pubkey {
                let pk = parse_pubkey_arg(&arg)?;
                let verified = SignedBundle::verify_bytes(&raw, &pk)?;
                print_bundle_summary("VERIFIED", verified.payload());
            } else {
                let (_env, payload) = SignedBundle::parse_unverified(&raw)?;
                print_bundle_summary("UNVERIFIED", &payload);
            }
            Ok(())
        }
    }
}

fn parse_pubkey_arg(arg: &str) -> anyhow::Result<PublicKey> {
    if let Ok(pk) = arg.trim().parse::<PublicKey>() {
        return Ok(pk);
    }
    let bytes = read_bounded_file(std::path::Path::new(arg), 256)
        .with_context(|| format!("invalid admin_pubkey {arg:?} (neither key nor readable file)"))?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("admin_pubkey file {arg:?} is not valid UTF-8"))?;
    text.trim()
        .parse::<PublicKey>()
        .with_context(|| format!("invalid admin public key in {arg}"))
}

fn print_bundle_summary(status: &str, payload: &BundlePayload) {
    println!("status:       {status}");
    println!("version:      {}", payload.version);
    println!("serial:       {}", payload.serial);
    println!("network:      {}", payload.network_name);
    println!("subnet:       {}", payload.subnet);
    println!("relays:       {}", payload.relay_urls.len());
    println!("devices:      {}", payload.devices.len());
    for dev in &payload.devices {
        println!(
            "  - {:<16} {}  {}  tags={:?}  routes={:?}  exit={}",
            dev.name, dev.ipv4, dev.endpoint_id, dev.tags, dev.advertise_routes, dev.exit_node
        );
    }
    println!("policy_rules: {}", payload.policy.rules.len());
    if !payload.dns.delegations.is_empty() {
        println!("dns_delegations: {}", payload.dns.delegations.len());
        for d in &payload.dns.delegations {
            println!("  - {:<24} -> {:?} (port {})", d.zone, d.devices, d.port);
        }
    }
}
