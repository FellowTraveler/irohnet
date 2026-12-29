//! Read-only IPC status server for `irohnet status` (Unix domain socket on
//! Linux/macOS, Windows Named Pipe on Windows).
//!
//! Exposes only public operational metadata (endpoint IDs, path types, bundle
//! serial, hosted identities, and guard counters) — never secret keys or tokens.

#[cfg(unix)]
#[path = "status_unix.rs"]
mod imp;

#[cfg(windows)]
#[path = "status_windows.rs"]
mod imp;

use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};

use crate::{guard::GuardStats, tunnel::path_kind_label};

pub use imp::{StatusServer, query_status};

pub(crate) const SNAPSHOT_CACHE_TTL: Duration = Duration::from_millis(250);
pub(crate) const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
pub(crate) const MAX_STATUS_BYTES: usize = 256 * 1024;
pub(crate) const MAX_CONCURRENT_CLIENTS: usize = 16;
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Default status IPC path used by installed daemons and `irohnet status`.
#[cfg(target_os = "linux")]
pub const DEFAULT_STATUS_SOCKET: &str = "/run/irohnet/irohnet.sock";

/// Default status IPC path used by installed daemons and `irohnet status`.
#[cfg(all(unix, not(target_os = "linux")))]
pub const DEFAULT_STATUS_SOCKET: &str = "/var/run/irohnet.sock";

/// Default Windows Named Pipe path used by installed daemons and `irohnet status`.
#[cfg(windows)]
pub const DEFAULT_STATUS_SOCKET: &str = r"\\.\pipe\irohnet-status";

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

/// Summary of an additional identity hosted in the same daemon via `extra_key_paths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedIdentityStatus {
    pub hostname: String,
    pub endpoint_id: String,
    pub virtual_ipv4: String,
    pub connected_peers: usize,
    pub guard: Option<GuardStatsSnapshot>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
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
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bundle_equivocations: u64,
    pub policy_rules: usize,
    pub dns_listen: Option<String>,
    pub dns_tld: String,
    pub advertise_routes: Vec<String>,
    pub peer_routes: Vec<String>,
    pub exit_node: bool,
    pub using_exit_node: Option<String>,
    pub guard: Option<GuardStatsSnapshot>,
    pub peers: Vec<PeerStatusEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_identities: Vec<HostedIdentityStatus>,
}

/// Callback supplying a fresh [`StatusSnapshot`] for each `irohnet status` query.
pub type StatusProvider = Arc<dyn Fn() -> StatusSnapshot + Send + Sync>;

pub(crate) type SnapshotCache = Arc<Mutex<Option<(Instant, Arc<Vec<u8>>)>>>;

pub(crate) fn render_cached_snapshot(
    cache: &SnapshotCache,
    provider: &StatusProvider,
) -> Option<Arc<Vec<u8>>> {
    let now = Instant::now();
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, ref bytes)) = *guard
        && now.saturating_duration_since(at) < SNAPSHOT_CACHE_TTL
    {
        return Some(bytes.clone());
    }
    let snapshot = provider();
    let mut bytes = serde_json::to_vec(&snapshot).ok()?;
    bytes.push(b'\n');
    let arc = Arc::new(bytes);
    *guard = Some((Instant::now(), arc.clone()));
    Some(arc)
}

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;
