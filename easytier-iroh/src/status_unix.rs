//! Unix domain socket implementation for [`super::StatusServer`] and [`super::query_status`].

use std::{
    fs,
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context as _, ensure};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use super::{
    ACCEPT_ERROR_BACKOFF, IO_TIMEOUT, MAX_CONCURRENT_CLIENTS, MAX_STATUS_BYTES, SnapshotCache,
    StatusProvider, StatusSnapshot, render_cached_snapshot,
};

/// Unix domain socket server emitting read-only JSON status snapshots.
pub struct StatusServer {
    listener: UnixListener,
    socket_path: PathBuf,
    bound_identity: (u64, u64),
    provider: StatusProvider,
}

impl StatusServer {
    /// Binds a fresh Unix socket at `socket_path` (removing any stale socket
    /// left by a previous crashed daemon).
    pub fn bind(socket_path: PathBuf, provider: StatusProvider) -> anyhow::Result<Self> {
        let parent = match socket_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                fs::create_dir_all(p).with_context(|| {
                    format!("failed to create status socket dir {}", p.display())
                })?;
                p
            }
            _ => Path::new("."),
        };

        let parent_meta = fs::metadata(parent)
            .with_context(|| format!("failed to stat status socket dir {}", parent.display()))?;
        let parent_mode = parent_meta.permissions().mode();
        // SAFETY: `geteuid()` is a standard POSIX query with no memory safety preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            ensure!(
                root_parent_dir_is_safe(parent_meta.uid(), parent_meta.gid(), parent_mode),
                "refusing to bind root status socket {} in untrusted/group-or-world-writable directory {}",
                socket_path.display(),
                parent.display()
            );
        } else {
            ensure!(
                parent_meta.uid() == euid && (parent_mode & 0o002 == 0),
                "refusing to bind status socket {} in directory {} not owned by uid {euid} or world-writable",
                socket_path.display(),
                parent.display()
            );
        }

        match fs::symlink_metadata(&socket_path) {
            Ok(meta) => {
                ensure!(
                    meta.file_type().is_socket(),
                    "refusing to remove non-socket path at status_socket_path {}",
                    socket_path.display()
                );
                match std::os::unix::net::UnixStream::connect(&socket_path) {
                    Ok(_) => {
                        anyhow::bail!(
                            "status socket {} is already served by another running irohnet daemon",
                            socket_path.display()
                        );
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        fs::remove_file(&socket_path).with_context(|| {
                            format!("failed to remove stale socket {}", socket_path.display())
                        })?;
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!(
                                "failed to probe existing status socket {}",
                                socket_path.display()
                            )
                        });
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect status socket {}", socket_path.display())
                });
            }
        }

        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("failed to bind status socket {}", socket_path.display()))?;

        let bound_meta = fs::symlink_metadata(&socket_path).with_context(|| {
            format!(
                "failed to stat bound status socket {}",
                socket_path.display()
            )
        })?;
        ensure!(
            bound_meta.file_type().is_socket(),
            "status socket path {} changed unexpectedly after bind",
            socket_path.display()
        );
        #[cfg(target_os = "macos")]
        if euid == 0
            && let Some(admin_gid) = lookup_admin_gid()
        {
            let _ = std::os::unix::fs::lchown(&socket_path, None, Some(admin_gid));
        }
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660)).with_context(
            || {
                format!(
                    "failed to set permissions on status socket {}",
                    socket_path.display()
                )
            },
        )?;
        Ok(Self {
            listener,
            socket_path,
            bound_identity: (bound_meta.dev(), bound_meta.ino()),
            provider,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Spawns the status accept loop until `cancel` triggers, then unlinks the socket.
    pub fn spawn(self, cancel: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
            let cache: SnapshotCache = Arc::new(Mutex::new(None));
            loop {
                let (mut stream, _) = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = self.listener.accept() => match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(%err, "status socket accept error");
                            tokio::select! {
                                biased;
                                () = cancel.cancelled() => break,
                                () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                            }
                            continue;
                        }
                    },
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let provider = self.provider.clone();
                let cache = cache.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Some(payload) = render_cached_snapshot(&cache, &provider) {
                        let _ = tokio::time::timeout(IO_TIMEOUT, async {
                            stream.write_all(&payload).await?;
                            stream.shutdown().await
                        })
                        .await;
                    }
                });
            }
            if fs::symlink_metadata(&self.socket_path).is_ok_and(|meta| {
                meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.bound_identity
            }) {
                let _ = fs::remove_file(&self.socket_path);
            }
        })
    }
}

/// Connects to a running daemon's Unix status socket and reads its [`StatusSnapshot`].
pub async fn query_status(socket_path: &Path) -> anyhow::Result<StatusSnapshot> {
    let stream = tokio::time::timeout(IO_TIMEOUT, UnixStream::connect(socket_path))
        .await
        .context("timed out connecting to irohnet status socket")?
        .with_context(|| {
            format!(
                "failed to connect to irohnet status socket {} (is the daemon running?)",
                socket_path.display()
            )
        })?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        IO_TIMEOUT,
        stream
            .take((MAX_STATUS_BYTES as u64) + 1)
            .read_to_end(&mut buf),
    )
    .await
    .context("timed out reading status response")?
    .context("failed reading status response")?;
    ensure!(
        buf.len() <= MAX_STATUS_BYTES,
        "status response exceeded {MAX_STATUS_BYTES} bytes"
    );
    serde_json::from_slice(&buf).context("failed to decode status JSON")
}

/// Returns `true` when a root-owned status socket parent directory cannot be
/// written by unprivileged users. On macOS, `/var/run` (`/private/var/run`) is
/// mode `0775 root:daemon` (gid 1, membership `root` only), so group-write for
/// privileged system groups (`wheel` / `daemon`) is allowed while world-write
/// or non-system group-write is still rejected.
fn root_parent_dir_is_safe(uid: u32, gid: u32, mode: u32) -> bool {
    if uid != 0 || (mode & 0o002 != 0) {
        return false;
    }
    if mode & 0o020 == 0 {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        matches!(gid, 0 | 1)
    }
    #[cfg(not(target_os = "macos"))]
    {
        gid == 0
    }
}

#[cfg(target_os = "macos")]
fn lookup_admin_gid() -> Option<u32> {
    let cname = std::ffi::CString::new("admin").ok()?;
    let mut buf = vec![0u8; 4096];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: `getgrnam_r` populates our owned `grp` and `buf` and sets `result`.
    let rc = unsafe {
        libc::getgrnam_r(
            cname.as_ptr(),
            grp.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() {
        // SAFETY: `result` is non-null and `rc == 0`.
        Some(unsafe { grp.assume_init().gr_gid })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::root_parent_dir_is_safe;

    #[test]
    fn root_parent_dir_policy_accepts_system_run_and_rejects_untrusted_writers() {
        assert!(root_parent_dir_is_safe(0, 0, 0o755));
        assert!(root_parent_dir_is_safe(0, 0, 0o750));
        assert!(root_parent_dir_is_safe(0, 0, 0o775));
        // Non-root owner or world-writable (/tmp) must always fail closed.
        assert!(!root_parent_dir_is_safe(501, 0, 0o755));
        assert!(!root_parent_dir_is_safe(0, 0, 0o1777));
        assert!(!root_parent_dir_is_safe(0, 0, 0o757));
        // Group-writable by non-system group (e.g. staff=20, admin=80) must fail closed.
        assert!(!root_parent_dir_is_safe(0, 20, 0o775));
        assert!(!root_parent_dir_is_safe(0, 80, 0o775));
        // macOS `/var/run` is `0775 root:daemon` (gid 1).
        #[cfg(target_os = "macos")]
        assert!(root_parent_dir_is_safe(0, 1, 0o775));
        #[cfg(not(target_os = "macos"))]
        assert!(!root_parent_dir_is_safe(0, 1, 0o775));
    }
}
