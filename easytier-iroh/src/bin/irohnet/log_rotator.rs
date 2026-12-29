//! Size-bounded in-process rotating log file writer for `irohnet up --log-file`.
//!
//! Eliminates the macOS `newsyslog` unlinked-inode bug where external log
//! rotation unlinks the open log file while the daemon keeps writing into the
//! dead inode forever.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context as _, ensure};
use tracing_subscriber::fmt::MakeWriter;

/// Default maximum log file size before rotation (10 MiB).
pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Default number of rotated historical log files to retain (`.1` .. `.N`).
pub const DEFAULT_LOG_KEEP: usize = 5;

struct RotatingState {
    path: PathBuf,
    file: File,
    bytes_written: u64,
    max_bytes: u64,
    keep: usize,
}

impl RotatingState {
    fn open(path: PathBuf, max_bytes: u64, keep: usize) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create log directory {}", parent.display()))?;
            verify_log_parent_dir(parent, &path)?;
        }
        let file = open_log_file(&path)?;
        let bytes_written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            file,
            bytes_written,
            max_bytes: max_bytes.max(64 * 1024),
            keep: keep.max(1),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        let _ = self.file.flush();
        for idx in (1..self.keep).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            if is_non_symlink_file(&src) && !is_symlink(&dst) {
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = rotated_path(&self.path, 1);
        if is_non_symlink_file(&self.path) && !is_symlink(&first) {
            let _ = fs::rename(&self.path, &first);
        }
        self.file = open_log_file(&self.path).map_err(io::Error::other)?;
        self.bytes_written = 0;
        Ok(())
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes_written.saturating_add(buf.len() as u64) > self.max_bytes {
            let _ = self.rotate();
        }
        let n = self.file.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        Ok(n)
    }
}

/// Thread-safe rotating file writer implementing `tracing_subscriber::fmt::MakeWriter`.
#[derive(Clone)]
pub struct RotatingFileWriter {
    state: Arc<Mutex<RotatingState>>,
}

impl RotatingFileWriter {
    pub fn open(path: PathBuf, max_bytes: u64, keep: usize) -> anyhow::Result<Self> {
        let state = RotatingState::open(path, max_bytes, keep)?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
    }
}

pub struct RotatingGuard {
    state: Arc<Mutex<RotatingState>>,
}

impl Write for RotatingGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file
            .flush()
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingGuard {
            state: self.state.clone(),
        }
    }
}

#[cfg(unix)]
fn verify_log_parent_dir(parent: &Path, log_path: &Path) -> anyhow::Result<()> {
    let link_meta = fs::symlink_metadata(parent)
        .with_context(|| format!("failed to inspect log directory {}", parent.display()))?;
    ensure!(
        !link_meta.file_type().is_symlink(),
        "refusing to write log file {} inside symlinked directory {}",
        log_path.display(),
        parent.display()
    );
    let meta = fs::metadata(parent)
        .with_context(|| format!("failed to stat log directory {}", parent.display()))?;
    // SAFETY: `geteuid()` is a standard POSIX query with no memory safety preconditions.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        ensure!(
            meta.uid() == 0 && (meta.permissions().mode() & 0o022 == 0),
            "refusing to write root log file {} in untrusted or group/world-writable directory {}",
            log_path.display(),
            parent.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_log_parent_dir(_parent: &Path, _log_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn is_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn open_log_file(path: &Path) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o640)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = opts
        .open(path)
        .with_context(|| format!("failed to open log file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat log file {}", path.display()))?;
    ensure!(
        meta.is_file(),
        "log file path {} is not a regular file",
        path.display()
    );
    #[cfg(unix)]
    let _ = file.set_permissions(fs::Permissions::from_mode(0o640));
    Ok(file)
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn open_log_file_rejects_symlinks_and_uses_0640() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.log");
        fs::write(&target, b"secret").unwrap();
        let link = dir.path().join("irohnet.log");
        symlink(&target, &link).unwrap();

        assert!(open_log_file(&link).is_err(), "symlink log must fail");

        let real = dir.path().join("real.log");
        let file = open_log_file(&real).unwrap();
        let mode = file.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }
}
