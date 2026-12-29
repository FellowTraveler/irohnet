//! Windows Named Pipe implementation for [`super::StatusServer`] and [`super::query_status`].

use std::{
    ffi::OsStr,
    io,
    os::windows::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, Mutex},
};

use anyhow::{Context as _, ensure};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
};

use super::{
    ACCEPT_ERROR_BACKOFF, IO_TIMEOUT, MAX_CONCURRENT_CLIENTS, MAX_STATUS_BYTES, SnapshotCache,
    StatusProvider, StatusSnapshot, render_cached_snapshot,
};

/// Windows Named Pipe server emitting read-only JSON status snapshots.
pub struct StatusServer {
    first_instance: NamedPipeServer,
    pipe_path: PathBuf,
    provider: StatusProvider,
}

impl StatusServer {
    /// Creates the exclusive first instance of a Windows Named Pipe at `pipe_path`
    /// (outbound-only, restricted to SYSTEM, Administrators, and the process owner).
    pub fn bind(pipe_path: PathBuf, provider: StatusProvider) -> anyhow::Result<Self> {
        let pipe_str = pipe_path.to_str().ok_or_else(|| {
            anyhow::anyhow!("invalid UTF-8 status pipe path {}", pipe_path.display())
        })?;
        ensure!(
            pipe_str.starts_with(r"\\.\pipe\"),
            "Windows status_socket_path must be a named pipe (e.g. \\\\.\\pipe\\irohnet-status), got {}",
            pipe_path.display()
        );
        let first_instance = create_hardened_pipe(&pipe_path, true).with_context(|| {
            format!(
                "failed to create status named pipe {} (is another daemon running?)",
                pipe_path.display()
            )
        })?;
        Ok(Self {
            first_instance,
            pipe_path,
            provider,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.pipe_path
    }

    /// Spawns the named-pipe accept loop until `cancel` triggers.
    pub fn spawn(self, cancel: CancellationToken) -> JoinHandle<()> {
        tokio::spawn(async move {
            let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
            let cache: SnapshotCache = Arc::new(Mutex::new(None));
            let mut server = self.first_instance;
            loop {
                let connected = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = server.connect() => res,
                };
                if let Err(err) = connected {
                    tracing::debug!(%err, "status pipe accept error");
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    }
                    continue;
                }
                let client_pipe = server;
                match create_hardened_pipe(&self.pipe_path, false) {
                    Ok(next) => server = next,
                    Err(err) => {
                        tracing::warn!(%err, "failed to create next status pipe instance");
                        break;
                    }
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let provider = self.provider.clone();
                let cache = cache.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut pipe = client_pipe;
                    if let Some(payload) = render_cached_snapshot(&cache, &provider) {
                        let _ = tokio::time::timeout(IO_TIMEOUT, pipe.write_all(&payload)).await;
                    }
                    // Drop `pipe` (CloseHandle) rather than calling `disconnect()`, which
                    // invokes `DisconnectNamedPipe` and discards unread buffered bytes
                    // with `ERROR_PIPE_NOT_CONNECTED (233)`.
                    drop(pipe);
                });
            }
        })
    }
}

fn create_hardened_pipe(pipe_path: &Path, first: bool) -> anyhow::Result<NamedPipeServer> {
    let sddl = match crate::key_store::current_windows_user_sid() {
        Ok(sid) if sid != "S-1-5-18" && sid != "S-1-5-32-544" => {
            format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
        }
        _ => "D:(A;;GA;;;SY)(A;;GA;;;BA)".to_owned(),
    };
    let wide: Vec<u16> = OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16; `ConvertStringSecurityDescriptorToSecurityDescriptorW`
    // allocates `sd` which we free via `LocalFree` after `create_with_security_attributes_raw`.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    ensure!(
        ok != 0 && !sd.is_null(),
        "failed to build Windows named pipe security descriptor: {}",
        io::Error::last_os_error()
    );
    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
    let _guard = SdGuard(sd);

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut opts = ServerOptions::new();
    opts.access_inbound(false)
        .access_outbound(true)
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: `sa` and its `lpSecurityDescriptor` remain valid for the duration of this call.
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_path,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        )
    }?;
    Ok(server)
}

/// Connects to a running daemon's Windows Named Pipe and reads its [`StatusSnapshot`].
pub async fn query_status(pipe_path: &Path) -> anyhow::Result<StatusSnapshot> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let client = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            match ClientOptions::new().read(true).write(false).open(pipe_path) {
                Ok(c) => return Ok(c),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .context("timed out connecting to irohnet status pipe")?
    .with_context(|| {
        format!(
            "failed to connect to irohnet status pipe {} (is the daemon running?)",
            pipe_path.display()
        )
    })?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        IO_TIMEOUT,
        client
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
