//! Persistent, rollback-protected on-disk store for a node's active
//! [`SignedBundle`] (design decision D10).

use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use anyhow::{Context as _, ensure};
use iroh::PublicKey;

use crate::bundle::{MAX_BUNDLE_BYTES, SignedBundle};

/// Outcome of offering a candidate signed bundle to [`BundleStore`].
#[derive(Debug, Clone)]
pub enum ApplyOutcome {
    /// Accepted, verified, persisted, and strictly newer than the previous serial.
    Applied(Arc<SignedBundle>),
    /// Valid signature, same serial as already active (no-op).
    AlreadyCurrent { serial: u64 },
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
}

impl BundleStore {
    /// Default path for the monotonic serial state file next to `bundle_path`.
    pub fn default_serial_state_path(bundle_path: &Path) -> PathBuf {
        let mut os = bundle_path.as_os_str().to_os_string();
        os.push(".serial");
        PathBuf::from(os)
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

        if persisted_serial.is_none_or(|prev| bundle.serial() > prev) {
            write_serial_state(&serial_state_path, bundle.serial())?;
        }

        Ok(Self {
            admin_pubkey,
            bundle_path,
            serial_state_path,
            current: RwLock::new(Arc::new(bundle)),
        })
    }

    /// Returns a snapshot of the currently active verified bundle.
    pub fn current(&self) -> Arc<SignedBundle> {
        self.current
            .read()
            .expect("bundle store lock poisoned")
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
        let mut guard = self.current.write().expect("bundle store lock poisoned");
        let current_serial = guard.serial();
        let offered_serial = candidate.serial();

        if offered_serial < current_serial {
            return Ok(ApplyOutcome::RejectedRollback {
                current: current_serial,
                offered: offered_serial,
            });
        }
        if offered_serial == current_serial {
            return Ok(ApplyOutcome::AlreadyCurrent {
                serial: current_serial,
            });
        }

        // Advance the monotonic serial state file BEFORE updating the bundle file
        // so a crash can never roll back to an older bundle.
        write_serial_state(&self.serial_state_path, offered_serial)?;
        if persist_bundle_file {
            atomic_write(&self.bundle_path, candidate.raw_bytes())?;
        }

        let arc = Arc::new(candidate);
        *guard = arc.clone();
        Ok(ApplyOutcome::Applied(arc))
    }
}

pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    let file =
        File::open(path).with_context(|| format!("failed to open bundle {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat bundle {}", path.display()))?;
    ensure!(
        meta.len() <= max_bytes as u64,
        "bundle {} size {} exceeds maximum {max_bytes} bytes",
        path.display(),
        meta.len()
    );
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read bundle {}", path.display()))?;
    ensure!(
        buf.len() <= max_bytes,
        "bundle {} exceeded maximum {max_bytes} bytes while reading",
        path.display()
    );
    Ok(buf)
}

fn read_serial_state(path: &Path) -> anyhow::Result<Option<u64>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read serial state {}", path.display()))?;
    let serial: u64 = raw
        .trim()
        .parse()
        .with_context(|| format!("corrupt serial state in {}", path.display()))?;
    ensure!(serial >= 1, "corrupt serial 0 in {}", path.display());
    Ok(Some(serial))
}

fn write_serial_state(path: &Path, serial: u64) -> anyhow::Result<()> {
    atomic_write(path, format!("{serial}\n").as_bytes())
}

pub(crate) fn atomic_write(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .with_context(|| format!("failed to open temp file {}", tmp_path.display()))?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
    drop(file);

    fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "failed to rename {} to {}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}
