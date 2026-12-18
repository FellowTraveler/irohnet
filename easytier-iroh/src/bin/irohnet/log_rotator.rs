//! Size-bounded in-process rotating log file writer for `irohnet up --log-file`.
//!
//! Eliminates the macOS `newsyslog` unlinked-inode bug where external log
//! rotation unlinks the open log file while the daemon keeps writing into the
//! dead inode forever.

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::Context as _;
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
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = rotated_path(&self.path, 1);
        let _ = fs::rename(&self.path, &first);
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

fn open_log_file(path: &Path) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o644);
    let file = opts
        .open(path)
        .with_context(|| format!("failed to open log file {}", path.display()))?;
    #[cfg(unix)]
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
    Ok(file)
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}
