//! Read-only Unix domain socket status IPC for `irohnet status` / `meshctl status`
//! (design decision D11: only the daemon binds the device key; CLI queries it).
//!
//! Exposes only public operational metadata (endpoint IDs, path types, bundle
//! serial, and guard counters) — never secret keys or private tokens.

use std::{
    fs,
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context as _, ensure};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

const SNAPSHOT_CACHE_TTL: Duration = Duration::from_millis(250);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

use crate::{guard::GuardStats, tunnel::path_kind_label};

/// Default Unix socket path used by installed daemons and `irohnet status`.
#[cfg(target_os = "linux")]
pub const DEFAULT_STATUS_SOCKET: &str = "/run/irohnet/irohnet.sock";

/// Default Unix socket path used by installed daemons and `irohnet status`.
#[cfg(not(target_os = "linux"))]
pub const DEFAULT_STATUS_SOCKET: &str = "/var/run/irohnet.sock";

const MAX_STATUS_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CLIENTS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Snapshot of [`GuardStats`] counters for JSON status output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStatsSnapshot {
    pub allowed_control: u64,
    pub allowed_data: u64,
    pub total_dropped: u64,
    pub policy_denied: u64,
    pub address_spoof: u64,
    #[serde(default)]
    pub local_multicast_egress: u64,
    #[serde(default)]
    pub dropped_ingress: u64,
    #[serde(default)]
    pub dropped_egress: u64,
    pub forbidden_flags: u64,
    pub fragmented_ip: u64,
    pub disallowed_packet_type: u64,
}

impl GuardStatsSnapshot {
    pub fn capture(stats: &GuardStats) -> Self {
        Self {
            allowed_control: stats.allowed_control.load(Ordering::Relaxed),
            allowed_data: stats.allowed_data.load(Ordering::Relaxed),
            total_dropped: stats.total_dropped(),
            policy_denied: stats.policy_denied.load(Ordering::Relaxed),
            address_spoof: stats.address_spoof.load(Ordering::Relaxed),
            local_multicast_egress: stats.local_multicast_egress.load(Ordering::Relaxed),
            dropped_ingress: stats.dropped_ingress.load(Ordering::Relaxed),
            dropped_egress: stats.dropped_egress.load(Ordering::Relaxed),
            forbidden_flags: stats.forbidden_flags.load(Ordering::Relaxed),
            fragmented_ip: stats.fragmented_ip.load(Ordering::Relaxed),
            disallowed_packet_type: stats.disallowed_packet_type.load(Ordering::Relaxed),
        }
    }
}

/// Live path status for one configured mesh peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatusEntry {
    pub name: Option<String>,
    pub endpoint_id: String,
    pub ipv4: Option<String>,
    pub connected: bool,
    pub path: String,
    pub remote_addr: Option<String>,
    pub max_datagram: Option<usize>,
}

impl PeerStatusEntry {
    pub fn from_connection(name: Option<String>, ipv4: Option<String>, conn: &Connection) -> Self {
        let paths = conn.paths();
        let selected = paths.iter().find(|p| p.is_selected());
        let (path, remote_addr) = match selected {
            Some(p) => (
                path_kind_label(p.remote_addr()).to_owned(),
                Some(p.remote_addr().to_string()),
            ),
            None => ("connecting".to_owned(), None),
        };
        Self {
            name,
            endpoint_id: conn.remote_id().to_string(),
            ipv4,
            connected: true,
            path,
            remote_addr,
            max_datagram: conn.max_datagram_size(),
        }
    }
}

/// Full operational status returned by the running `irohnet` daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub version: String,
    pub mode: String,
    pub hostname: String,
    pub endpoint_id: String,
    pub virtual_ipv4: String,
    pub uptime_secs: u64,
    pub bundle_serial: Option<u64>,
    pub policy_rules: usize,
    pub dns_listen: Option<String>,
    pub dns_tld: String,
    pub advertise_routes: Vec<String>,
    pub peer_routes: Vec<String>,
    pub exit_node: bool,
    pub using_exit_node: Option<String>,
    pub guard: Option<GuardStatsSnapshot>,
    pub peers: Vec<PeerStatusEntry>,
}

/// Callback supplying a fresh [`StatusSnapshot`] for each `irohnet status` query.
pub type StatusProvider = Arc<dyn Fn() -> StatusSnapshot + Send + Sync>;

type SnapshotCache = Arc<Mutex<Option<(Instant, Arc<Vec<u8>>)>>>;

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
                parent_meta.uid() == 0 && (parent_mode & 0o002 == 0),
                "refusing to bind root status socket {} in untrusted/world-writable directory {}",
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
                // Probe whether another live daemon owns this socket before unlinking.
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
        // Read-only public status endpoint: allow non-root users to run `irohnet status`.
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666)).with_context(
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
                    let payload = {
                        let now = Instant::now();
                        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some((at, ref bytes)) = *guard
                            && now.saturating_duration_since(at) < SNAPSHOT_CACHE_TTL
                        {
                            Some(bytes.clone())
                        } else {
                            let snapshot = provider();
                            if let Ok(mut bytes) = serde_json::to_vec(&snapshot) {
                                bytes.push(b'\n');
                                let arc = Arc::new(bytes);
                                *guard = Some((Instant::now(), arc.clone()));
                                Some(arc)
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(payload) = payload {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn status_server_round_trips_snapshot_and_cleans_up_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("irohnet.sock");
        let expected = StatusSnapshot {
            version: "0.1.0".to_owned(),
            mode: "signed-bundle".to_owned(),
            hostname: "mac-arm".to_owned(),
            endpoint_id: "abcd".to_owned(),
            virtual_ipv4: "10.77.0.1/16".to_owned(),
            uptime_secs: 42,
            bundle_serial: Some(7),
            policy_rules: 3,
            dns_listen: Some("127.0.0.1:10053".to_owned()),
            dns_tld: "mesh".to_owned(),
            advertise_routes: vec!["198.51.100.0/24".to_owned()],
            peer_routes: Vec::new(),
            exit_node: true,
            using_exit_node: None,
            guard: Some(GuardStatsSnapshot {
                allowed_control: 10,
                allowed_data: 50,
                total_dropped: 2,
                policy_denied: 1,
                address_spoof: 1,
                local_multicast_egress: 0,
                dropped_ingress: 2,
                dropped_egress: 0,
                forbidden_flags: 0,
                fragmented_ip: 0,
                disallowed_packet_type: 0,
            }),
            peers: vec![PeerStatusEntry {
                name: Some("mac-intel".to_owned()),
                endpoint_id: "ef01".to_owned(),
                ipv4: Some("10.77.0.2".to_owned()),
                connected: true,
                path: "direct".to_owned(),
                remote_addr: Some("ip:192.168.1.5:41641".to_owned()),
                max_datagram: Some(1288),
            }],
        };

        let snap_clone = expected.clone();
        let server =
            StatusServer::bind(sock.clone(), Arc::new(move || snap_clone.clone())).unwrap();
        let cancel = CancellationToken::new();
        server.spawn(cancel.clone());

        let got = query_status(&sock).await.unwrap();
        assert_eq!(got, expected);

        // Second bind on an active socket must fail instead of stealing it.
        let snap_clone2 = expected.clone();
        assert!(StatusServer::bind(sock.clone(), Arc::new(move || snap_clone2.clone())).is_err());

        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !sock.exists(),
            "status socket should be unlinked on shutdown"
        );
    }
}
