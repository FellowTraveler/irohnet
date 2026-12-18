//! Windows Named Pipe implementation for [`super::StatusServer`] and [`super::query_status`].

use std::{
    path::{Path, PathBuf},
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
    /// Creates the exclusive first instance of a Windows Named Pipe at `pipe_path`.
    /// Fails if another running `irohnet` daemon already owns the same pipe name.
    pub fn bind(pipe_path: PathBuf, provider: StatusProvider) -> anyhow::Result<Self> {
        let pipe_str = pipe_path.to_str().ok_or_else(|| {
            anyhow::anyhow!("invalid UTF-8 status pipe path {}", pipe_path.display())
        })?;
        ensure!(
            pipe_str.starts_with(r"\\.\pipe\"),
            "Windows status_socket_path must be a named pipe (e.g. \\\\.\\pipe\\irohnet-status), got {}",
            pipe_path.display()
        );
        let first_instance = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&pipe_path)
            .with_context(|| {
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
                match ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&self.pipe_path)
                {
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

/// Connects to a running daemon's Windows Named Pipe and reads its [`StatusSnapshot`].
pub async fn query_status(pipe_path: &Path) -> anyhow::Result<StatusSnapshot> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let client = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            match ClientOptions::new().open(pipe_path) {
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
