//! Local signed-bundle disk watcher with non-blocking metadata polling and retry.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use tokio_util::sync::CancellationToken;

use super::BundleRuntime;
use crate::bundle::ApplyOutcome;

const DISK_POLL_INTERVAL: Duration = Duration::from_millis(1500);

pub(super) async fn disk_watch_loop(rt: Arc<BundleRuntime>, cancel: CancellationToken) {
    let init_path = rt.store().bundle_path().to_path_buf();
    let mut last_stamp = tokio::task::spawn_blocking(move || file_stamp(&init_path))
        .await
        .ok()
        .flatten();
    let mut interval = tokio::time::interval(DISK_POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            _ = interval.tick() => {
                let path = rt.store().bundle_path().to_path_buf();
                let stamp = tokio::task::spawn_blocking(move || file_stamp(&path))
                    .await
                    .ok()
                    .flatten();
                if stamp.is_some() && stamp != last_stamp {
                    let store = rt.store().clone();
                    let reload_res = match tokio::task::spawn_blocking(move || store.reload_from_disk()).await {
                        Ok(res) => res,
                        Err(err) => {
                            tracing::error!(%err, "disk bundle reload task panicked");
                            continue;
                        }
                    };
                    match reload_res {
                        Ok(ApplyOutcome::Applied(_)) => {
                            last_stamp = stamp;
                            if let Err(err) = rt.apply_latest_from_store() {
                                tracing::error!(%err, "failed applying reloaded bundle from disk");
                            } else {
                                rt.spawn_gossip_to_peers();
                            }
                        }
                        Ok(ApplyOutcome::AlreadyCurrent { .. }) => {
                            last_stamp = stamp;
                        }
                        Ok(ApplyOutcome::RejectedEquivocation { serial }) => {
                            last_stamp = stamp;
                            tracing::error!(
                                serial,
                                "ignoring equivocating signed bundle on disk (same serial, different signature)"
                            );
                        }
                        Ok(ApplyOutcome::RejectedRollback { current, offered }) => {
                            last_stamp = stamp;
                            tracing::warn!(current, offered, "ignoring rollback bundle on disk");
                        }
                        Err(err) => {
                            // Do NOT advance `last_stamp` on transient/torn read errors so the
                            // next tick retries once the file write completes.
                            tracing::warn!(%err, "ignoring invalid bundle update on disk; will retry");
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}
