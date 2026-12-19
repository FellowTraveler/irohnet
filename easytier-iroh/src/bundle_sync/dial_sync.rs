//! Dynamic EasyTier `ManualConnector` synchronization for policy-scoped peering.

use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Mutex, Weak},
};

use easytier::instance::factory::NativeCoreInstance;
use iroh::EndpointId;

use super::BundleRuntime;
use crate::{endpoint_url, parse_endpoint_url};

/// Callback invoked by [`BundleRuntime`] whenever a verified bundle update
/// changes the set of policy-permitted data-plane peers to dial.
pub type DialPeersSync = Arc<dyn Fn(&HashSet<EndpointId>) + Send + Sync>;

#[derive(Default)]
pub(super) struct DialSyncSlot(Mutex<Option<DialPeersSync>>);

impl DialSyncSlot {
    pub(super) fn set(&self, sync: DialPeersSync) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(sync);
    }

    pub(super) fn notify(&self, desired: &HashSet<EndpointId>) {
        let cb = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(desired);
        }
    }
}

impl fmt::Debug for DialSyncSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let attached = self.0.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        f.debug_struct("DialSyncSlot")
            .field("attached", &attached)
            .finish()
    }
}

/// Attaches a live [`NativeCoreInstance`] to `runtime` so bundle hot-reloads
/// immediately add connectors for newly permitted peers and remove connectors
/// for revoked or newly policy-isolated peers without restarting the daemon.
pub fn attach_instance_dial_sync(runtime: &BundleRuntime, instance: &Arc<NativeCoreInstance>) {
    let weak: Weak<NativeCoreInstance> = Arc::downgrade(instance);
    runtime.set_dial_peers_sync(Arc::new(move |desired| {
        let Some(inst) = weak.upgrade() else {
            return;
        };
        sync_instance_connectors(&inst, desired);
    }));
}

pub(super) fn sync_instance_connectors(
    instance: &NativeCoreInstance,
    desired: &HashSet<EndpointId>,
) {
    let mut existing = HashSet::new();
    for snap in instance.list_connectors() {
        if let Ok(peer_id) = parse_endpoint_url(&snap.url) {
            if desired.contains(&peer_id) {
                existing.insert(peer_id);
            } else if instance.remove_connector(&snap.url) {
                tracing::info!(
                    peer = %peer_id.fmt_short(),
                    "removed EasyTier connector for peer"
                );
            }
        }
    }

    for &peer_id in desired {
        let was_present = existing.contains(&peer_id);
        match endpoint_url(peer_id) {
            Ok(url) => match instance.add_connector(url) {
                Ok(()) => {
                    if !was_present {
                        tracing::info!(
                            peer = %peer_id.fmt_short(),
                            "added EasyTier connector for peer"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        peer = %peer_id.fmt_short(),
                        %err,
                        "failed to add EasyTier connector for peer"
                    );
                }
            },
            Err(err) => {
                tracing::warn!(
                    peer = %peer_id.fmt_short(),
                    %err,
                    "failed to format EasyTier peer URL"
                );
            }
        }
    }
}
