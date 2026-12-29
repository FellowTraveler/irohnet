//! Persistent, rollback-protected on-disk store for a node's active
//! [`SignedBundle`] (design decision D10).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context as _, bail, ensure};
use iroh::PublicKey;
use rand::RngCore as _;

use crate::bundle::{MAX_BUNDLE_BYTES, SignedBundle};

/// Outcome of offering a candidate signed bundle to [`BundleStore`].
#[derive(Debug, Clone)]
pub enum ApplyOutcome {
    /// Accepted, verified, persisted, and strictly newer than the previous serial.
    Applied(Arc<SignedBundle>),
    /// Valid signature, same serial as already active (no-op).
    AlreadyCurrent { serial: u64 },
    /// Valid signature, same serial as active, but different signature/payload (admin equivocation).
    RejectedEquivocation { serial: u64 },
    /// Valid signature, but serial is older than the highest serial seen (anti-rollback).
    RejectedRollback { current: u64, offered: u64 },
}

/// Persistent, rollback-protected store for a node's active [`SignedBundle`].
#[derive(Debug)]
pub struct BundleStore {
    admin_pubkey: PublicKey,
    bundle_path: PathBuf,
    serial_state_path: PathBuf,
    current: RwLock<Arc<SignedBundle>>,
    equivocations: AtomicU64,
}

impl BundleStore {
    /// Default path for the monotonic serial state file next to `bundle_path`.
    pub fn default_serial_state_path(bundle_path: &Path) -> PathBuf {
        let mut os = bundle_path.as_os_str().to_os_string();
        os.push(".serial");
        PathBuf::from(os)
    }

    /// Read-only inspection of `bundle_path` against `admin_pubkey` and any
    /// persisted serial state file, without mutating disk (safe for `irohnet info`
    /// and non-root callers while a daemon is running).
    pub fn inspect(
        admin_pubkey: PublicKey,
        bundle_path: &Path,
        serial_state_path: Option<&Path>,
    ) -> anyhow::Result<SignedBundle> {
        let default_serial;
        let serial_path = match serial_state_path {
            Some(p) => p,
            None => {
                default_serial = Self::default_serial_state_path(bundle_path);
                &default_serial
            }
        };
        let persisted_serial = read_serial_state(serial_path)?;
        let raw = read_bounded_file(bundle_path, MAX_BUNDLE_BYTES)?;
        let bundle = SignedBundle::verify_bytes(&raw, &admin_pubkey)
            .with_context(|| format!("invalid signed bundle at {}", bundle_path.display()))?;

        if let Some(min_serial) = persisted_serial {
            ensure!(
                bundle.serial() >= min_serial,
                "refusing bundle rollback: {} has serial {} < persisted serial {min_serial}",
                bundle_path.display(),
                bundle.serial()
            );
        }
        Ok(bundle)
    }

    /// Loads and verifies `bundle_path` against `admin_pubkey`, enforcing the
    /// persisted monotonic serial in `serial_state_path`.
    pub fn load(
        admin_pubkey: PublicKey,
        bundle_path: PathBuf,
        serial_state_path: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let serial_state_path =
            serial_state_path.unwrap_or_else(|| Self::default_serial_state_path(&bundle_path));
        let persisted_serial = read_serial_state(&serial_state_path)?;
        let raw = read_bounded_file(&bundle_path, MAX_BUNDLE_BYTES)?;
        let bundle = SignedBundle::verify_bytes(&raw, &admin_pubkey)
            .with_context(|| format!("invalid signed bundle at {}", bundle_path.display()))?;

        if let Some(min_serial) = persisted_serial {
            ensure!(
                bundle.serial() >= min_serial,
                "refusing bundle rollback: {} has serial {} < persisted serial {min_serial}",
                bundle_path.display(),
                bundle.serial()
            );
        }

        if persisted_serial.is_none() && bundle.serial() > 1 {
            tracing::warn!(
                serial = bundle.serial(),
                serial_path = %serial_state_path.display(),
                "serial state file missing for bundle with serial > 1; recreating rollback floor"
            );
        }
        // Always write/preflight the serial state file on startup so a read-only
        // or misconfigured serial directory fails loudly instead of silently
        // disabling rollback persistence later.
        write_serial_state(&serial_state_path, bundle.serial())?;

        Ok(Self {
            admin_pubkey,
            bundle_path,
            serial_state_path,
            current: RwLock::new(Arc::new(bundle)),
            equivocations: AtomicU64::new(0),
        })
    }

    /// Number of valid-signature same-serial equivocating bundles rejected since startup.
    pub fn equivocation_count(&self) -> u64 {
        self.equivocations.load(Ordering::Relaxed)
    }

    /// Returns a snapshot of the currently active verified bundle.
    pub fn current(&self) -> Arc<SignedBundle> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn admin_pubkey(&self) -> PublicKey {
        self.admin_pubkey
    }

    pub fn bundle_path(&self) -> &Path {
        &self.bundle_path
    }

    /// Verifies and applies a candidate signed bundle received over the network.
    pub fn apply_network_bundle(&self, raw: &[u8]) -> anyhow::Result<ApplyOutcome> {
        self.apply_inner(raw, true)
    }

    /// Re-reads `bundle_path` from disk and applies it if its serial increased.
    pub fn reload_from_disk(&self) -> anyhow::Result<ApplyOutcome> {
        let raw = read_bounded_file(&self.bundle_path, MAX_BUNDLE_BYTES)?;
        self.apply_inner(&raw, false)
    }

    fn apply_inner(&self, raw: &[u8], persist_bundle_file: bool) -> anyhow::Result<ApplyOutcome> {
        let candidate = SignedBundle::verify_bytes(raw, &self.admin_pubkey)?;
        let mut guard = self.current.write().unwrap_or_else(|e| e.into_inner());
        let current_serial = guard.serial();
        let offered_serial = candidate.serial();

        if offered_serial < current_serial {
            return Ok(ApplyOutcome::RejectedRollback {
                current: current_serial,
                offered: offered_serial,
            });
        }
        if offered_serial == current_serial {
            if candidate.signature() != guard.signature() {
                self.equivocations.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    serial = current_serial,
                    "rejected equivocating signed bundle with same serial but different signature"
                );
                return Ok(ApplyOutcome::RejectedEquivocation {
                    serial: current_serial,
                });
            }
            return Ok(ApplyOutcome::AlreadyCurrent {
                serial: current_serial,
            });
        }

        // Persist and fsync the new bundle BEFORE advancing the serial state file so
        // an ENOSPC or crash mid-update can never leave `.serial` ahead of `bundle.signed`
        // and brick subsequent daemon startups. On crash between the two writes,
        // `BundleStore::load` observes the newer `bundle.signed` and cleanly advances `.serial`.
        if persist_bundle_file {
            atomic_write_with_mode(&self.bundle_path, candidate.raw_bytes(), 0o640)?;
        }
        write_serial_state(&self.serial_state_path, offered_serial)?;

        let arc = Arc::new(candidate);
        *guard = arc.clone();
        Ok(ApplyOutcome::Applied(arc))
    }
}

/// Reads a regular file with a strict upper bound before allocating memory.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Open with O_NONBLOCK so a FIFO/named pipe cannot hang open() before is_file() rejects it.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("failed to open file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat file {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "path {} is not a regular file",
        path.display()
    );
    ensure!(
        meta.len() <= max_bytes as u64,
        "file {} size {} exceeds maximum {max_bytes} bytes",
        path.display(),
        meta.len()
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read file {}", path.display()))?;
    ensure!(
        buf.len() <= max_bytes,
        "file {} exceeded maximum {max_bytes} bytes while reading",
        path.display()
    );
    Ok(buf)
}

fn read_serial_state(path: &Path) -> anyhow::Result<Option<u64>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to open serial state {}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat serial state {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "serial state path {} is not a regular file",
        path.display()
    );
    ensure!(
        meta.len() <= 64,
        "serial state {} size {} exceeds 64 bytes",
        path.display(),
        meta.len()
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(65)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read serial state {}", path.display()))?;
    ensure!(
        bytes.len() <= 64,
        "serial state {} exceeded 64 bytes while reading",
        path.display()
    );
    let raw = String::from_utf8(bytes)
        .with_context(|| format!("corrupt UTF-8 in serial state {}", path.display()))?;
    let serial: u64 = raw
        .trim()
        .parse()
        .with_context(|| format!("corrupt serial state in {}", path.display()))?;
    ensure!(serial >= 1, "corrupt serial 0 in {}", path.display());
    Ok(Some(serial))
}

fn write_serial_state(path: &Path, serial: u64) -> anyhow::Result<()> {
    atomic_write_with_mode(path, format!("{serial}\n").as_bytes(), 0o640)
}

/// Atomically writes `content` to `path` with mode `0644` (Unix) using a random
/// `O_EXCL` temporary file in the same directory, `fsync` on both file and parent dir.
pub fn atomic_write(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    atomic_write_with_mode(path, content, 0o644)
}

/// Atomically writes `content` to `path` with explicit Unix file permissions `mode`.
pub fn atomic_write_with_mode(path: &Path, content: &[u8], mode: u32) -> anyhow::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)
                .with_context(|| format!("failed to create directory {}", p.display()))?;
            p
        }
        _ => Path::new("."),
    };

    let (mut file, tmp_path) = create_unique_temp_file(path, mode)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to rename {} to {}",
                tmp_path.display(),
                path.display()
            )
        });
    }

    // Directory fsync for crash durability; surface Unix failures as warnings.
    #[cfg(unix)]
    match File::open(parent) {
        Ok(dir) => {
            if let Err(err) = dir.sync_all() {
                tracing::warn!(dir = %parent.display(), %err, "failed to fsync parent directory after atomic write");
            }
        }
        Err(err) => {
            tracing::warn!(dir = %parent.display(), %err, "failed to open parent directory for fsync");
        }
    }
    #[cfg(not(unix))]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn create_unique_temp_file(target: &Path, mode: u32) -> anyhow::Result<(File, PathBuf)> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    for _ in 0..16 {
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let suffix = crate::hex::encode(&nonce);
        let mut tmp_name = target.as_os_str().to_os_string();
        tmp_name.push(format!(".tmp.{suffix}"));
        let tmp_path = PathBuf::from(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(mode);

        match opts.open(&tmp_path) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(mode)) {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(err).with_context(|| {
                            format!("failed to set mode on temp file {}", tmp_path.display())
                        });
                    }
                }
                return Ok((file, tmp_path));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to create temp file {}", tmp_path.display()));
            }
        }
    }
    bail!(
        "failed to allocate unique temp file for {}",
        target.display()
    )
}
