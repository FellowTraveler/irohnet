//! Bounded per-peer initial packet burst queue for on-demand lazy dialing.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::Ipv4Addr,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use easytier::instance::factory::NativeCoreInstance;
use easytier_core::host::packet::HostPacket;
use iroh::EndpointId;
use tokio_util::sync::CancellationToken;

const MAX_QUEUED_PACKETS_PER_PEER: usize = 16;
const MAX_TOTAL_QUEUED_PACKETS: usize = 256;
const PACKET_QUEUE_TTL: Duration = Duration::from_secs(4);
const REPLAY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const REPLAY_MAX_WAIT: Duration = Duration::from_secs(5);

struct QueuedPacket {
    queued_at: Instant,
    payload: Vec<u8>,
}

/// Thread-safe bounded burst queue that holds the first few IPv4 packets while
/// a lazy-dialed peer finishes its iroh QUIC + EasyTier handshake, then replays
/// them once the EasyTier route appears.
#[derive(Default)]
pub(super) struct LazyPacketQueue {
    pending: Mutex<HashMap<EndpointId, VecDeque<QueuedPacket>>>,
    replay_inflight: Mutex<HashSet<EndpointId>>,
}

impl LazyPacketQueue {
    pub(super) fn enqueue_and_spawn_replay(
        self: &Arc<Self>,
        target: EndpointId,
        dst_ip: Ipv4Addr,
        payload: &[u8],
        now: Instant,
        instance: Weak<NativeCoreInstance>,
        cancel: CancellationToken,
    ) {
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let total: usize = map.values().map(VecDeque::len).sum();
            if total >= MAX_TOTAL_QUEUED_PACKETS {
                return;
            }
            let queue = map.entry(target).or_default();
            while queue.len() >= MAX_QUEUED_PACKETS_PER_PEER {
                queue.pop_front();
            }
            queue.push_back(QueuedPacket {
                queued_at: now,
                payload: payload.to_vec(),
            });
        }

        let inserted = self
            .replay_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(target);
        if !inserted {
            return;
        }

        let queue = self.clone();
        tokio::spawn(async move {
            queue
                .replay_when_routed(target, dst_ip, instance, cancel)
                .await;
        });
    }

    pub(super) fn remove_peers(&self, peers: &[EndpointId]) {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        for peer in peers {
            map.remove(peer);
        }
    }

    pub(super) fn prune_expired(&self, now: Instant) {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, queue| {
            while let Some(front) = queue.front() {
                if now.saturating_duration_since(front.queued_at) > PACKET_QUEUE_TTL {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
    }

    async fn replay_when_routed(
        self: Arc<Self>,
        target: EndpointId,
        dst_ip: Ipv4Addr,
        instance: Weak<NativeCoreInstance>,
        cancel: CancellationToken,
    ) {
        struct ReplayGuard {
            queue: Arc<LazyPacketQueue>,
            target: EndpointId,
        }
        impl Drop for ReplayGuard {
            fn drop(&mut self) {
                self.queue
                    .replay_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.target);
            }
        }
        let _guard = ReplayGuard {
            queue: self.clone(),
            target,
        };

        let deadline = tokio::time::Instant::now() + REPLAY_MAX_WAIT;
        loop {
            let Some(inst) = instance.upgrade() else {
                return;
            };
            let (dst_peers, _) = inst.peer_manager().get_msg_dst_peer_ipv4(&dst_ip).await;
            if !dst_peers.is_empty() {
                let drained = self
                    .pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&target)
                    .unwrap_or_default();
                let now = Instant::now();
                let plane = inst.packet_plane();
                for pkt in drained {
                    if now.saturating_duration_since(pkt.queued_at) <= PACKET_QUEUE_TTL {
                        let _ = plane
                            .send_local_ip_packet(HostPacket::copy_from_payload(&pkt.payload))
                            .await;
                    }
                }
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&target);
                return;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(REPLAY_POLL_INTERVAL) => {}
            }
        }
    }
}
