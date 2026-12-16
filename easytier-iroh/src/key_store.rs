//! Persistent device secret key storage with `0600` permission enforcement and
//! an advisory daemon lock.
//!
//! Only the running daemon may bind an `iroh::Endpoint` with the device key
//! (design decision D11: iroh relays allow one live connection per key).
//! [`load_or_create_and_lock`] holds an exclusive advisory lock on the key file
//! for the lifetime of the returned [`DeviceKey`]. CLI commands such as `info`
//! call [`read_endpoint_id`], which derives or reads only the public
//! [`EndpointId`] without taking the daemon lock or opening an endpoint.

use std::{
    fmt,
    fs::{self, File, OpenOptions, TryLockError},
    io::{ErrorKind, Read as _, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    str::FromStr as _,
};

use anyhow::{Context as _, bail, ensure};
use iroh::{EndpointId, SecretKey};
use rand::RngCore as _;
use zeroize::Zeroizing;

use crate::bundle_store::{atomic_write_with_mode, read_bounded_file};

/// Exact mode for newly created device secret key files (`rw-------`).
const SECRET_KEY_MODE: u32 = 0o600;

/// Permission bits forbidden on an existing secret key file (any group/other access).
const FORBIDDEN_MODE_BITS: u32 = 0o077;

/// Mode for the sibling public endpoint ID file (`rw-r--r--`).
const PUBLIC_ID_MODE: u32 = 0o644;

/// Number of lowercase hex characters encoding a 32-byte Ed25519 secret key.
const SECRET_HEX_LEN: usize = 64;

/// A loaded device key paired with the open exclusive lock on its key file.
///
/// Dropping this handle releases the advisory lock so a restarted daemon can
/// bind the same key.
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

/// Creates a new `0600` device key at `key_path` if missing, or validates the
/// existing one, writes the sibling `.pub` file, and returns its [`EndpointId`].
pub fn init_key(key_path: &Path) -> anyhow::Result<EndpointId> {
    let device_key = load_or_create_and_lock(key_path)?;
    Ok(device_key.endpoint_id())
}

/// Loads `key_path` (creating it with mode `0600` if it does not yet exist),
/// verifies permissions via `fstat`, acquires an exclusive non-blocking lock,
/// refreshes the sibling `.pub` file, and returns [`DeviceKey`].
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

/// Loads an existing `key_path`, verifies that no group/other permission bits
/// are set, acquires an exclusive non-blocking lock, and refreshes `.pub` when
/// missing or stale.
pub fn load_and_lock(key_path: &Path) -> anyhow::Result<DeviceKey> {
    let mut file = open_and_check_permissions(key_path)?;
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

    let secret_key = read_secret_from_file(&mut file, key_path)?;
    let id = secret_key.public();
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
                "could not refresh sibling public ID file (continuing with loaded secret key)"
            );
        }
    }
    Ok(DeviceKey {
        secret_key,
        _lock: file,
    })
}

/// Reads the device's public [`EndpointId`] without taking the daemon lock and
/// without binding an iroh endpoint.
///
/// If `key_path` is readable, verifies its `0600` permissions and derives the
/// ID directly. If `key_path` returns `PermissionDenied` (for example, a
/// root-owned LaunchDaemon key read by a non-root user), falls back to the
/// sibling `.pub` file.
pub fn read_endpoint_id(key_path: &Path) -> anyhow::Result<EndpointId> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(key_path)
    {
        Ok(mut file) => {
            verify_file_permissions(&file, key_path)?;
            let secret = read_secret_from_file(&mut file, key_path)?;
            Ok(secret.public())
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            let pub_path = public_id_path(key_path);
            let bytes = read_bounded_file(&pub_path, 256).with_context(|| {
                format!(
                    "cannot read key {} (permission denied) and fallback {} is unavailable",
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
        Err(err) => {
            Err(err).with_context(|| format!("failed to open device key {}", key_path.display()))
        }
    }
}

fn create_new_key_file(key_path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create key parent directory {}", parent.display())
        })?;
    }

    let secret = SecretKey::generate();
    let encoded = encode_secret_hex(&secret);

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_name = key_path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{suffix}"));
    let tmp_path = PathBuf::from(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SECRET_KEY_MODE)
        .open(&tmp_path)
        .with_context(|| format!("failed to create temp device key {}", tmp_path.display()))?;

    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(SECRET_KEY_MODE))?;
        file.write_all(encoded.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed to write device key {}", key_path.display()));
    }

    let link_res = fs::hard_link(&tmp_path, key_path);
    let _ = fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => {
            if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty())
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
            let pub_path = public_id_path(key_path);
            if pub_path != key_path {
                write_public_id_file(&pub_path, secret.public())?;
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("failed to install device key {}", key_path.display()))
        }
    }
}

fn open_and_check_permissions(key_path: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(key_path)
        .with_context(|| format!("failed to open device key {}", key_path.display()))?;
    verify_file_permissions(&file, key_path)?;
    Ok(file)
}

fn verify_file_permissions(file: &File, key_path: &Path) -> anyhow::Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat device key {}", key_path.display()))?;
    ensure!(
        meta.is_file(),
        "device key path {} is not a regular file",
        key_path.display()
    );
    // SAFETY: `geteuid()` is a standard POSIX query with no memory safety preconditions.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.uid() == euid,
        "refusing to use device key {} owned by uid {} (expected current euid {euid})",
        key_path.display(),
        meta.uid()
    );
    let mode = meta.permissions().mode() & 0o777;
    ensure!(
        mode & FORBIDDEN_MODE_BITS == 0,
        "refusing to use device key {} with insecure permissions {:04o}; expected 0600",
        key_path.display(),
        mode
    );
    Ok(())
}

fn read_secret_from_file(file: &mut File, key_path: &Path) -> anyhow::Result<SecretKey> {
    let mut raw = Zeroizing::new(String::new());
    file.take(257)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read device key {}", key_path.display()))?;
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
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = Zeroizing::new(secret.to_bytes());
    let mut out = Zeroizing::new(String::with_capacity(SECRET_HEX_LEN));
    for &byte in bytes.iter() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn write_public_id_file(pub_path: &Path, id: EndpointId) -> anyhow::Result<()> {
    atomic_write_with_mode(pub_path, format!("{id}\n").as_bytes(), PUBLIC_ID_MODE)
        .with_context(|| format!("failed to write public ID file {}", pub_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_0600_key_and_reloads_same_endpoint_id() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("nested").join("device.key");

        let id1 = init_key(&key_path).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let pub_text = fs::read_to_string(public_id_path(&key_path)).unwrap();
        assert_eq!(pub_text.trim(), id1.to_string());

        let id2 = init_key(&key_path).unwrap();
        assert_eq!(id1, id2);

        let loaded = load_and_lock(&key_path).unwrap();
        assert_eq!(loaded.endpoint_id(), id1);
    }

    #[test]
    fn refuses_group_or_other_readable_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("device.key");
        init_key(&key_path).unwrap();

        for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o601] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = load_and_lock(&key_path).unwrap_err().to_string();
            assert!(
                err.contains("insecure permissions"),
                "expected permission error for mode {bad_mode:04o}, got: {err}"
            );
            assert!(read_endpoint_id(&key_path).is_err());
        }
    }

    #[test]
    fn refuses_malformed_or_truncated_key_file() {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("empty.key", ""),
            ("short.key", "deadbeef\n"),
            ("nonhex.key", &"z".repeat(64)),
        ] {
            let key_path = dir.path().join(name);
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key_path)
                .unwrap();
            f.write_all(content.as_bytes()).unwrap();
            assert!(
                load_and_lock(&key_path).is_err(),
                "expected error for {name}"
            );
        }
    }

    #[test]
    fn exclusive_lock_blocks_second_daemon_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("device.key");
        let id = init_key(&key_path).unwrap();

        let first = load_and_lock(&key_path).unwrap();
        assert_eq!(first.endpoint_id(), id);

        let err = load_and_lock(&key_path).unwrap_err().to_string();
        assert!(err.contains("already locked"), "{err}");

        // read_endpoint_id does not take the daemon lock, so it succeeds while
        // the daemon is running.
        assert_eq!(read_endpoint_id(&key_path).unwrap(), id);

        drop(first);
        let second = load_and_lock(&key_path).unwrap();
        assert_eq!(second.endpoint_id(), id);
    }

    #[test]
    fn debug_output_never_contains_secret_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("device.key");
        let device_key = load_or_create_and_lock(&key_path).unwrap();

        let secret_hex = encode_secret_hex(device_key.secret_key());
        let debug_str = format!("{device_key:?}");
        assert!(debug_str.contains(&device_key.endpoint_id().to_string()));
        assert!(!debug_str.contains(secret_hex.as_str()));
    }
}
