//! Persistent device secret key storage with strict permission enforcement
//! and an exclusive daemon lock (Unix `flock` / Windows `LockFileEx`).
//!
//! Only the running daemon may bind an `iroh::Endpoint` with the device key
//! (design decision D11: iroh relays allow one live connection per key).
//! [`load_or_create_and_lock`] holds an exclusive lock on the key file for the
//! lifetime of the returned [`DeviceKey`]. CLI commands such as `info` call
//! [`read_endpoint_id`], which derives or reads only the public [`EndpointId`]
//! without taking the daemon lock or opening an endpoint.

#[cfg(unix)]
#[path = "key_store_unix.rs"]
mod platform;

#[cfg(windows)]
#[path = "key_store_windows.rs"]
mod platform;

use std::{
    fmt,
    fs::{self, File, TryLockError},
    io::{ErrorKind, Read as _, Write as _},
    path::{Path, PathBuf},
    str::FromStr as _,
};

use anyhow::{Context as _, bail, ensure};
use iroh::{EndpointId, SecretKey};
use rand::RngCore as _;
use zeroize::Zeroizing;

use crate::{
    bundle_store::{atomic_write_with_mode, read_bounded_file},
    key_encrypt::{
        decrypt_secret_key, encrypt_secret_key, is_encrypted_key_text, parse_encrypted_envelope,
    },
};

/// Exact Unix mode for newly created device secret key files (`rw-------`).
#[cfg(unix)]
pub(super) const SECRET_KEY_MODE: u32 = 0o600;

/// Mode for the sibling public endpoint ID file (`rw-r--r--`).
const PUBLIC_ID_MODE: u32 = 0o644;

/// Number of lowercase hex characters encoding a 32-byte Ed25519 secret key.
const SECRET_HEX_LEN: usize = 64;

/// Maximum on-disk byte size accepted for raw or encrypted key files.
const MAX_KEY_FILE_BYTES: usize = 4096;

#[cfg(windows)]
pub(crate) fn current_windows_user_sid() -> anyhow::Result<String> {
    platform::current_process_user_sid()
}

/// A loaded device key paired with the open exclusive lock on its key file.
///
/// Dropping this handle releases the lock so a restarted daemon can bind the
/// same key.
pub struct DeviceKey {
    secret_key: SecretKey,
    _lock: File,
}

impl DeviceKey {
    /// Returns the device's Ed25519 secret key.
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Returns the public [`EndpointId`] derived from this device key.
    pub fn endpoint_id(&self) -> EndpointId {
        self.secret_key.public()
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("endpoint_id", &self.endpoint_id().to_string())
            .finish_non_exhaustive()
    }
}

/// Path to the sibling public endpoint ID file (for example `device.pub` next
/// to `device.key`). Contains only the public [`EndpointId`].
pub fn public_id_path(key_path: &Path) -> PathBuf {
    if key_path.extension().and_then(|ext| ext.to_str()) == Some("key") {
        key_path.with_extension("pub")
    } else {
        let mut os = key_path.as_os_str().to_os_string();
        os.push(".pub");
        PathBuf::from(os)
    }
}

/// Creates a new device key at `key_path` if missing, or validates the existing
/// one, writes the sibling `.pub` file, and returns its [`EndpointId`].
pub fn init_key(key_path: &Path) -> anyhow::Result<EndpointId> {
    let device_key = load_or_create_and_lock(key_path)?;
    let id = device_key.endpoint_id();
    let pub_path = public_id_path(key_path);
    if pub_path != key_path {
        let already_matches = fs::read_to_string(&pub_path)
            .ok()
            .and_then(|s| EndpointId::from_str(s.trim()).ok())
            .is_some_and(|existing| existing == id);
        if !already_matches && let Err(err) = write_public_id_file(&pub_path, id) {
            tracing::warn!(
                path = %pub_path.display(),
                %err,
                "could not refresh sibling public ID file"
            );
        }
    }
    Ok(id)
}

/// Loads `key_path` (creating it with restricted permissions if it does not yet
/// exist), verifies permissions, acquires an exclusive non-blocking lock, and
/// returns [`DeviceKey`].
pub fn load_or_create_and_lock(key_path: &Path) -> anyhow::Result<DeviceKey> {
    ensure!(
        key_path.extension().and_then(|ext| ext.to_str()) != Some("pub"),
        "refusing to use a .pub path ({}) as a secret key file",
        key_path.display()
    );
    match fs::symlink_metadata(key_path) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            create_new_key_file(key_path)?;
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to inspect key path {}", key_path.display()));
        }
    }
    load_and_lock(key_path)
}

/// Loads an existing `key_path` read-only, verifies ownership and permissions,
/// and acquires an exclusive non-blocking lock without writing to the key's
/// directory. Fails if the key is passphrase-encrypted (use
/// [`load_and_lock_with_passphrase`] for encrypted admin keys).
pub fn load_and_lock(key_path: &Path) -> anyhow::Result<DeviceKey> {
    load_and_lock_with_passphrase(key_path, None)
}

/// Loads and locks an existing raw or passphrase-encrypted key file.
pub fn load_and_lock_with_passphrase(
    key_path: &Path,
    passphrase: Option<&str>,
) -> anyhow::Result<DeviceKey> {
    let mut file = platform::open_and_check_permissions(key_path)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            bail!(
                "device key {} is already locked by another running irohnet instance",
                key_path.display()
            );
        }
        Err(TryLockError::Error(err)) => {
            return Err(err)
                .with_context(|| format!("failed to lock device key {}", key_path.display()));
        }
    }

    let secret_key = read_secret_from_file(&mut file, key_path, passphrase)?;
    Ok(DeviceKey {
        secret_key,
        _lock: file,
    })
}

/// Returns `true` if `key_path` contains an encrypted key envelope.
pub fn is_encrypted_key_file(key_path: &Path) -> anyhow::Result<bool> {
    let mut file = platform::open_and_check_permissions(key_path)?;
    let raw = read_key_text(&mut file, key_path)?;
    Ok(is_encrypted_key_text(&raw))
}

/// Creates a brand-new passphrase-encrypted signing key at `key_path` (refusing
/// to overwrite an existing file) and writes its sibling `.pub` file.
pub fn create_encrypted_key_file(key_path: &Path, passphrase: &str) -> anyhow::Result<EndpointId> {
    ensure!(
        key_path.extension().and_then(|ext| ext.to_str()) != Some("pub"),
        "refusing to use a .pub path ({}) as a secret key file",
        key_path.display()
    );
    ensure!(
        fs::symlink_metadata(key_path).is_err(),
        "refusing to overwrite existing key file {}",
        key_path.display()
    );
    let secret = SecretKey::generate();
    let encoded = encrypt_secret_key(&secret, passphrase)?;
    write_new_restricted_key_file(key_path, encoded.as_bytes(), secret.public(), false)?;
    Ok(secret.public())
}

/// Encrypts an existing unencrypted signing key at `key_path` in place using
/// `passphrase`, refusing if it is already encrypted.
pub fn encrypt_existing_key_file(key_path: &Path, passphrase: &str) -> anyhow::Result<EndpointId> {
    ensure!(
        !is_encrypted_key_file(key_path)?,
        "key file {} is already encrypted",
        key_path.display()
    );
    let existing = load_and_lock(key_path)?;
    let pubkey = existing.endpoint_id();
    let encoded = encrypt_secret_key(existing.secret_key(), passphrase)?;
    // Round-trip verify before touching disk so a bug can never corrupt admin.key.
    let verified = decrypt_secret_key(&encoded, passphrase)?;
    ensure!(
        verified.to_bytes() == existing.secret_key().to_bytes(),
        "encrypted key self-check failed"
    );
    // Release exclusive lock before atomic rename (required on Windows).
    drop(existing);
    write_new_restricted_key_file(key_path, encoded.as_bytes(), pubkey, true)?;
    Ok(pubkey)
}

/// Reads the device's public [`EndpointId`] without taking the daemon lock.
/// Falls back to the sibling `.pub` file on permission denied or Windows lock violation.
pub fn read_endpoint_id(key_path: &Path) -> anyhow::Result<EndpointId> {
    match platform::open_readonly_no_follow(key_path) {
        Ok(mut file) => {
            platform::verify_file_permissions(&file, key_path)?;
            match read_key_text(&mut file, key_path) {
                Ok(raw) if is_encrypted_key_text(&raw) => {
                    Ok(parse_encrypted_envelope(&raw)?.pubkey)
                }
                Ok(raw) => parse_raw_secret(&raw, key_path).map(|s| s.public()),
                Err(err) if platform::is_lock_violation_error(&err) => {
                    read_fallback_public_id(key_path)
                }
                Err(err) => Err(err),
            }
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => read_fallback_public_id(key_path),
        Err(err) => {
            Err(err).with_context(|| format!("failed to open device key {}", key_path.display()))
        }
    }
}

fn read_fallback_public_id(key_path: &Path) -> anyhow::Result<EndpointId> {
    let pub_path = public_id_path(key_path);
    let bytes = read_bounded_file(&pub_path, 256).with_context(|| {
        format!(
            "cannot read key {} and fallback {} is unavailable",
            key_path.display(),
            pub_path.display()
        )
    })?;
    let raw = String::from_utf8(bytes)
        .with_context(|| format!("non-UTF-8 endpoint ID in {}", pub_path.display()))?;
    raw.trim()
        .parse::<EndpointId>()
        .with_context(|| format!("invalid endpoint ID in {}", pub_path.display()))
}

fn create_new_key_file(key_path: &Path) -> anyhow::Result<()> {
    let secret = SecretKey::generate();
    let mut encoded = encode_secret_hex(&secret);
    encoded.push('\n');
    write_new_restricted_key_file(key_path, encoded.as_bytes(), secret.public(), false)
}

fn write_new_restricted_key_file(
    key_path: &Path,
    contents: &[u8],
    pubkey: EndpointId,
    replace_existing: bool,
) -> anyhow::Result<()> {
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create key parent directory {}", parent.display())
        })?;
    }

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_name = key_path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{suffix}"));
    let tmp_path = PathBuf::from(tmp_name);

    let mut file = platform::create_restricted_temp_key(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed to write device key {}", key_path.display()));
    }

    let installed = if replace_existing {
        if let Err(err) = fs::rename(&tmp_path, key_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err)
                .with_context(|| format!("failed to replace key file {}", key_path.display()));
        }
        true
    } else {
        let link_res = fs::hard_link(&tmp_path, key_path);
        let _ = fs::remove_file(&tmp_path);
        match link_res {
            Ok(()) => true,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => false,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to install device key {}", key_path.display())
                });
            }
        }
    };
    if installed {
        platform::finalize_created_key(key_path, !replace_existing)?;
        let pub_path = public_id_path(key_path);
        if pub_path != key_path {
            write_public_id_file(&pub_path, pubkey)?;
        }
    }
    Ok(())
}

fn read_key_text(file: &mut File, key_path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(String::new());
    file.take((MAX_KEY_FILE_BYTES as u64) + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read device key {}", key_path.display()))?;
    ensure!(
        raw.len() <= MAX_KEY_FILE_BYTES,
        "malformed key in {}: file exceeds {MAX_KEY_FILE_BYTES} bytes",
        key_path.display()
    );
    Ok(raw)
}

fn read_secret_from_file(
    file: &mut File,
    key_path: &Path,
    passphrase: Option<&str>,
) -> anyhow::Result<SecretKey> {
    let raw = read_key_text(file, key_path)?;
    if is_encrypted_key_text(&raw) {
        let pass = passphrase.ok_or_else(|| {
            anyhow::anyhow!(
                "key {} is passphrase-encrypted; pass --passphrase-file, set IROHNET_ADMIN_KEY_PASSPHRASE, or run interactively",
                key_path.display()
            )
        })?;
        return decrypt_secret_key(&raw, pass);
    }
    parse_raw_secret(&raw, key_path)
}

fn parse_raw_secret(raw: &str, key_path: &Path) -> anyhow::Result<SecretKey> {
    ensure!(
        raw.len() <= 256,
        "malformed device key in {}: file exceeds 256 bytes",
        key_path.display()
    );
    let trimmed = raw.trim();
    ensure!(
        trimmed.len() == SECRET_HEX_LEN && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "malformed device key in {}: expected {SECRET_HEX_LEN} hex characters",
        key_path.display()
    );
    SecretKey::from_str(trimmed)
        .map_err(|_| anyhow::anyhow!("malformed device key in {}", key_path.display()))
}

fn encode_secret_hex(secret: &SecretKey) -> Zeroizing<String> {
    let bytes = Zeroizing::new(secret.to_bytes());
    Zeroizing::new(crate::hex::encode(&*bytes))
}

fn write_public_id_file(pub_path: &Path, id: EndpointId) -> anyhow::Result<()> {
    atomic_write_with_mode(pub_path, format!("{id}\n").as_bytes(), PUBLIC_ID_MODE)
        .with_context(|| format!("failed to write public ID file {}", pub_path.display()))
}

#[cfg(test)]
#[path = "key_store_tests.rs"]
mod tests;
