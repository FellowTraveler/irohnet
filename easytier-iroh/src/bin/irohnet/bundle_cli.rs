//! Admin bundle subcommands (`irohnet bundle {keygen,sign,verify,show}`).

use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use clap::Subcommand;
use easytier_iroh::{
    bundle::{BundlePayload, MAX_BUNDLE_BYTES, SignedBundle},
    bundle_store::{atomic_write, read_bounded_file},
    key_store::{
        create_encrypted_key_file, encrypt_existing_key_file, init_key, is_encrypted_key_file,
    },
};
use iroh::PublicKey;

use crate::passphrase::{load_admin_key_interactive, read_new_key_passphrase};

/// Sibling lock file serializing all admin signing operations (`bundle sign` and `invite`).
pub(crate) fn admin_sign_lock_path(admin_key_path: &Path) -> PathBuf {
    let mut os = admin_key_path.as_os_str().to_os_string();
    os.push(".sign.lock");
    PathBuf::from(os)
}

/// Sibling high-water serial file preventing accidental same-serial equivocation
/// across `irohnet bundle sign` and `irohnet invite`.
pub(crate) fn admin_serial_path(admin_key_path: &Path) -> PathBuf {
    let mut os = admin_key_path.as_os_str().to_os_string();
    os.push(".serial");
    PathBuf::from(os)
}

pub(crate) fn acquire_admin_sign_lock(admin_key_path: &Path) -> anyhow::Result<File> {
    let lock_path = admin_sign_lock_path(admin_key_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed to open admin sign lock {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("failed to acquire admin sign lock {}", lock_path.display()))?;
    Ok(file)
}

pub(crate) fn read_admin_high_water_serial(admin_key_path: &Path) -> anyhow::Result<u64> {
    let path = admin_serial_path(admin_key_path);
    match read_bounded_file(&path, 64) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes)
                .with_context(|| format!("invalid UTF-8 in {}", path.display()))?;
            let serial: u64 = text
                .trim()
                .parse()
                .with_context(|| format!("corrupt serial in {}", path.display()))?;
            Ok(serial)
        }
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn record_admin_high_water_serial(
    admin_key_path: &Path,
    serial: u64,
) -> anyhow::Result<()> {
    let path = admin_serial_path(admin_key_path);
    atomic_write(&path, format!("{serial}\n").as_bytes())
        .with_context(|| format!("failed to update admin serial state {}", path.display()))
}

#[derive(Subcommand, Debug)]
pub enum BundleCommand {
    /// Generate a 0600 offline admin signing keypair and print its public key.
    Keygen {
        /// Output path for the 0600 admin secret key (sibling .pub file also written).
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Encrypt the generated admin key at rest with Argon2id + XChaCha20-Poly1305.
        #[arg(long)]
        encrypt: bool,
        /// File containing the passphrase for --encrypt (implies --encrypt; avoids TTY prompt).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Encrypt an existing unencrypted 0600 admin.key in place with a passphrase.
    EncryptKey {
        /// Path to the existing unencrypted admin secret key.
        #[arg(long)]
        admin_key: PathBuf,
        /// Optional file containing the new passphrase (or set IROHNET_ADMIN_KEY_PASSPHRASE / prompt).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Sign a bundle payload TOML with the offline admin secret key.
    Sign {
        /// Path to the 0600 admin secret key (raw or passphrase-encrypted).
        #[arg(long)]
        admin_key: PathBuf,
        /// Optional passphrase file when admin_key is encrypted (or IROHNET_ADMIN_KEY_PASSPHRASE / prompt).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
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
        BundleCommand::Keygen {
            out,
            encrypt,
            passphrase_file,
        } => {
            let encrypted = encrypt || passphrase_file.is_some();
            let pubkey = if encrypted {
                ensure!(
                    out.extension().and_then(|ext| ext.to_str()) != Some("pub"),
                    "refusing to use a .pub path ({}) as a secret key file",
                    out.display()
                );
                ensure!(
                    fs::symlink_metadata(&out).is_err(),
                    "refusing to overwrite existing key file {}",
                    out.display()
                );
                let pass = read_new_key_passphrase(passphrase_file.as_deref())?;
                create_encrypted_key_file(&out, &pass)?
            } else {
                init_key(&out)?
            };
            let pub_path = easytier_iroh::key_store::public_id_path(&out);
            println!("admin_pubkey: {pubkey}");
            println!("key_path:     {}", out.display());
            println!("pub_path:     {}", pub_path.display());
            if encrypted {
                println!("encrypted:    yes (argon2id + xchacha20poly1305)");
            }
            Ok(())
        }
        BundleCommand::EncryptKey {
            admin_key,
            passphrase_file,
        } => {
            let _sign_lock = acquire_admin_sign_lock(&admin_key)?;
            ensure!(
                !is_encrypted_key_file(&admin_key)?,
                "key file {} is already encrypted",
                admin_key.display()
            );
            let pass = read_new_key_passphrase(passphrase_file.as_deref())?;
            let pubkey = encrypt_existing_key_file(&admin_key, &pass)?;
            println!("encrypted:    {}", admin_key.display());
            println!("admin_pubkey: {pubkey}");
            Ok(())
        }
        BundleCommand::Sign {
            admin_key,
            passphrase_file,
            input,
            out,
        } => {
            let _sign_lock = acquire_admin_sign_lock(&admin_key)?;
            let key = load_admin_key_interactive(&admin_key, passphrase_file.as_deref())?;
            let raw_bytes = read_bounded_file(&input, MAX_BUNDLE_BYTES)?;
            let raw = String::from_utf8(raw_bytes)
                .with_context(|| format!("{} is not valid UTF-8", input.display()))?;
            let payload = BundlePayload::from_toml_str(&raw)?;
            let last_serial = read_admin_high_water_serial(&admin_key)?;
            ensure!(
                payload.serial > last_serial,
                "refusing to sign bundle at serial {} <= previously signed serial {last_serial} for {}; increment serial to {} to prevent equivocation",
                payload.serial,
                admin_key.display(),
                last_serial.saturating_add(1)
            );
            let signed = SignedBundle::sign(&payload, key.secret_key())?;
            atomic_write(&out, signed.raw_bytes())
                .with_context(|| format!("failed to write {}", out.display()))?;
            record_admin_high_water_serial(&admin_key, payload.serial)?;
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
