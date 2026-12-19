//! Fail-closed per-tunnel mesh guard (design decisions D3, D4, D5).
//!
//! Runs inside [`IrohTunnel`](crate::tunnel::IrohTunnel) on both ingress and
//! egress where both the cryptographically proven remote [`EndpointId`] and
//! the plaintext EasyTier [`ZCPacket`] are available. Every parse error,
//! unknown packet type, forbidden flag, fragmented IP packet, spoofed address,
//! or policy miss fails closed (drop + atomic counter).

mod l4;
mod scope;
mod stats;

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Instant,
};

use arc_swap::ArcSwap;
use easytier_core::packet::{PacketType, ZCPacket};
use iroh::EndpointId;

use self::{
    scope::{classify_route_scope, is_allowed_control_type},
    stats::ControlBucket,
};
use crate::{conntrack::Conntrack, policy::CompiledPolicy};

pub use self::stats::{GuardDecision, GuardDropReason, GuardStats};
pub use crate::packet_parse::{ParsedIpv4, ParsedL4, parse_ipv4_packet};

/// Callback invoked when [`MeshGuard`] allows a data-plane IPv4 packet on
/// ingress or egress, used by the MGLRU tunnel pool to keep active peers warm.
pub type DataActivityHook = Arc<dyn Fn(EndpointId) + Send + Sync>;

struct ActivityHookSlot(OnceLock<DataActivityHook>);

impl std::fmt::Debug for ActivityHookSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityHookSlot")
            .field("attached", &self.0.get().is_some())
            .finish()
    }
}

/// Shared, dynamically updatable mesh guard installed on every [`IrohTunnel`](crate::tunnel::IrohTunnel).
#[derive(Debug)]
pub struct MeshGuard {
    pub(super) local_id: EndpointId,
    /// Local EasyTier `peer_id` learned on the first outbound `HandShake` (or set explicitly).
    /// Enforces zero multi-hop forwarding across peers for `RpcReq`/`RpcResp`/`Data`.
    local_easytier_peer_id: AtomicU32,
    policy: ArcSwap<CompiledPolicy>,
    pub(super) conntrack: Mutex<Conntrack>,
    control_buckets: Mutex<HashMap<EndpointId, ControlBucket>>,
    stats: Arc<GuardStats>,
    data_activity: ActivityHookSlot,
}

impl MeshGuard {
    pub fn new(local_id: EndpointId, initial_policy: Arc<CompiledPolicy>) -> Self {
        let mut ct = Conntrack::default();
        ct.clear_for_serial(initial_policy.serial());
        Self {
            local_id,
            local_easytier_peer_id: AtomicU32::new(0),
            policy: ArcSwap::from(initial_policy),
            conntrack: Mutex::new(ct),
            control_buckets: Mutex::new(HashMap::new()),
            stats: Arc::new(GuardStats::default()),
            data_activity: ActivityHookSlot(OnceLock::new()),
        }
    }

    /// Registers a one-time zero-lock hook invoked on every allowed data packet
    /// (both ingress and egress) with the authenticated remote [`EndpointId`].
    pub fn set_data_activity_hook(&self, hook: DataActivityHook) {
        let _ = self.data_activity.0.set(hook);
    }

    /// Explicitly binds this guard's local EasyTier `peer_id` for strict
    /// zero-forwarding checks on routed packet types (`RpcReq`/`RpcResp`/`Data`).
    pub fn set_local_easytier_peer_id(&self, peer_id: u32) {
        if peer_id != 0 {
            self.local_easytier_peer_id
                .store(peer_id, Ordering::Release);
        }
    }

    /// Atomically swaps in a new compiled policy, advances the conntrack serial fence,
    /// and flushes tracked flows + stale control buckets so newly revoked rules or peers
    /// take effect immediately without races.
    pub fn update_policy(&self, next: Arc<CompiledPolicy>) {
        let new_serial = next.serial();
        self.policy.store(next);
        self.conntrack
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_for_serial(new_serial);
        self.control_buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn policy(&self) -> Arc<CompiledPolicy> {
        self.policy.load_full()
    }

    pub fn stats(&self) -> &Arc<GuardStats> {
        &self.stats
    }

    /// Inspects an inbound packet received from `remote_id`.
    pub fn check_ingress(&self, remote_id: EndpointId, packet: &ZCPacket) -> GuardDecision {
        self.check_packet(remote_id, packet, false, Instant::now())
    }

    /// Inspects an outbound packet about to be sent to `remote_id`.
    pub fn check_egress(&self, remote_id: EndpointId, packet: &ZCPacket) -> GuardDecision {
        self.check_packet(remote_id, packet, true, Instant::now())
    }

    pub(crate) fn check_packet(
        &self,
        remote_id: EndpointId,
        packet: &ZCPacket,
        is_egress: bool,
        now: Instant,
    ) -> GuardDecision {
        match self.evaluate(remote_id, packet, is_egress, now) {
            Ok(is_data) => {
                if is_data {
                    self.stats.allowed_data.fetch_add(1, Ordering::Relaxed);
                    if let Some(hook) = self.data_activity.0.get() {
                        hook(remote_id);
                    }
                } else {
                    self.stats.allowed_control.fetch_add(1, Ordering::Relaxed);
                }
                GuardDecision::Allow
            }
            Err(reason) => {
                self.stats.record_drop(reason, is_egress);
                GuardDecision::Deny(reason)
            }
        }
    }

    fn evaluate(
        &self,
        remote_id: EndpointId,
        packet: &ZCPacket,
        is_egress: bool,
        now: Instant,
    ) -> Result<bool, GuardDropReason> {
        let hdr = packet
            .peer_manager_header()
            .ok_or(GuardDropReason::MalformedHeader)?;

        let policy = self.policy.load();
        let local_ip = policy
            .ipv4_of(&self.local_id)
            .ok_or(GuardDropReason::NotAMember)?;
        let remote_ip = policy
            .ipv4_of(&remote_id)
            .ok_or(GuardDropReason::NotAMember)?;

        // D5: fail closed if EasyTier encryption, compression, or no-proxy bypass flags are set.
        if hdr.is_encrypted() || hdr.is_compressed() || hdr.is_no_proxy() {
            return Err(GuardDropReason::ForbiddenFlags);
        }

        // D4: no multi-hop peer forwarding for either control or data packets. EasyTier sets
        // `forward_counter = 1` on creation and increments once to `2` on direct send.
        if hdr.forward_counter == 0 || hdr.forward_counter > 2 {
            return Err(GuardDropReason::ForwardedData);
        }

        let is_exit_flag = hdr.is_exit_node();
        let ptype = hdr.packet_type;
        self.enforce_zero_forwarding(
            ptype,
            hdr.from_peer_id.get(),
            hdr.to_peer_id.get(),
            is_egress,
        )?;

        if is_allowed_control_type(ptype) {
            return self.check_control_packet(remote_id, is_egress, is_exit_flag, now);
        }
        if ptype != PacketType::Data as u8 {
            return Err(GuardDropReason::DisallowedPacketType);
        }

        let parsed = parse_ipv4_packet(packet.payload())?;
        let scope = classify_route_scope(
            &policy,
            self.local_id,
            remote_id,
            local_ip,
            remote_ip,
            parsed.src_ip,
            parsed.dst_ip,
            is_egress,
            is_exit_flag,
        )?;
        let (ct_local_ip, ct_remote_ip) = if is_egress {
            (parsed.src_ip, parsed.dst_ip)
        } else {
            (parsed.dst_ip, parsed.src_ip)
        };

        self.check_l4(
            &policy,
            remote_id,
            scope,
            ct_local_ip,
            ct_remote_ip,
            parsed.l4,
            is_egress,
            now,
        )?;
        Ok(true)
    }

    fn enforce_zero_forwarding(
        &self,
        ptype: u8,
        from_peer_id: u32,
        to_peer_id: u32,
        is_egress: bool,
    ) -> Result<(), GuardDropReason> {
        if is_egress && ptype == PacketType::HandShake as u8 && from_peer_id != 0 {
            let _ = self.local_easytier_peer_id.compare_exchange(
                0,
                from_peer_id,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
        let is_routed_type = ptype == PacketType::Data as u8
            || ptype == PacketType::RpcReq as u8
            || ptype == PacketType::RpcResp as u8;
        if is_routed_type {
            let local_et_id = self.local_easytier_peer_id.load(Ordering::Acquire);
            if local_et_id != 0 {
                if is_egress && from_peer_id != local_et_id {
                    return Err(GuardDropReason::ForwardedData);
                }
                if !is_egress && to_peer_id != local_et_id {
                    return Err(GuardDropReason::ForwardedData);
                }
            }
        }
        Ok(())
    }

    fn check_control_packet(
        &self,
        remote_id: EndpointId,
        is_egress: bool,
        is_exit_flag: bool,
        now: Instant,
    ) -> Result<bool, GuardDropReason> {
        if is_exit_flag {
            return Err(GuardDropReason::ForbiddenFlags);
        }
        if !is_egress {
            let mut buckets = self
                .control_buckets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let bucket = buckets
                .entry(remote_id)
                .or_insert_with(|| ControlBucket::new(now));
            if !bucket.take(now) {
                return Err(GuardDropReason::ControlRateLimited);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_routing;
