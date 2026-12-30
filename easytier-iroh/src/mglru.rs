//! Multi-Generational LRU (MGLRU) standby tunnel pool (4 generations × 4
//! frequency tiers) that never evicts actively communicating peers and caps
//! only inactive (control-overhead-only / idle) tunnels.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use serde::{Deserialize, Serialize};

/// Number of MGLRU aging generations (mirrors Linux MGLRU's 4-generation ring).
pub const NR_GENS: u64 = 4;

/// Default maximum number of inactive standby tunnels kept open (and `auto`
/// mode eager threshold). Active tunnels carrying real data are never capped.
pub const DEFAULT_MAX_INACTIVE_TUNNELS: usize = 32;

/// Upper cap on the active-data recency window (seconds).
pub const MAX_ACTIVE_WINDOW_SECS: u64 = 30;

/// Default idle teardown timeout (seconds) for warm/hot standby tunnels.
pub const DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS: u64 = 300;

/// Minimum allowed idle teardown timeout (seconds) to avoid thrashing handshakes.
pub const MIN_IDLE_TUNNEL_TIMEOUT_SECS: u64 = 10;

/// Data-plane tunnel lifecycle mode configured in `node.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelPoolMode {
    /// Stay eager while `policy_peers.len() <= max_inactive_tunnels`, and switch
    /// automatically to on-demand lazy dialing above that threshold.
    #[default]
    Auto,
    /// Always dial all policy-permitted peers eagerly at startup.
    Eager,
    /// Always dial policy-permitted peers on demand (first packet) and bound
    /// inactive tunnels to `max_inactive_tunnels` + `idle_tunnel_timeout_secs`.
    Lazy,
}

impl TunnelPoolMode {
    /// Returns whether on-demand lazy dialing + inactive-tunnel eviction should
    /// be active for the given permitted peer count and inactive-tunnel limit.
    pub fn is_lazy_for(self, policy_peer_count: usize, max_inactive: usize) -> bool {
        match self {
            Self::Eager => false,
            Self::Lazy => true,
            Self::Auto => policy_peer_count > max_inactive,
        }
    }
}

/// Tunable parameters for [`MglruPeerPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MglruConfig {
    /// Maximum number of inactive standby tunnels retained (`0` closes tunnels
    /// as soon as they go inactive). Active tunnels are never evicted.
    pub max_inactive: usize,
    /// Peers with real `Data` traffic within this window are considered active
    /// and exempt from capacity eviction.
    pub active_window: Duration,
    /// Idle teardown timeout for warm/hot standby tunnels (tier >= 1).
    pub idle_timeout: Duration,
    /// Faster idle teardown timeout for one-shot cold standby tunnels (tier 0).
    pub cold_idle_timeout: Duration,
    /// Aging interval for MGLRU generation advances.
    pub gen_interval: Duration,
}

impl MglruConfig {
    /// Builds an [`MglruConfig`] from `max_inactive` and `idle_timeout`.
    pub fn from_limits(max_inactive: usize, idle_timeout: Duration) -> Self {
        let idle_timeout = idle_timeout.max(Duration::from_secs(2));
        let active_window = (idle_timeout / 10)
            .clamp(
                Duration::from_secs(2),
                Duration::from_secs(MAX_ACTIVE_WINDOW_SECS),
            )
            .min(idle_timeout / 2)
            .max(Duration::from_secs(1));
        let cold_idle_timeout = (idle_timeout / 3).max(active_window);
        Self {
            max_inactive,
            active_window,
            idle_timeout,
            cold_idle_timeout,
            gen_interval: (idle_timeout / (NR_GENS as u32)).max(Duration::from_secs(1)),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerSlot {
    gen_seq: u64,
    refs: u8,
    last_active: Instant,
    has_data_activity: bool,
    outbound_dialed: bool,
}

impl PeerSlot {
    fn tier(&self) -> u8 {
        match self.refs {
            0..=1 => 0,
            2..=3 => 1,
            4..=7 => 2,
            _ => 3,
        }
    }
}

/// Outcome returned by [`MglruPeerPool::touch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchOutcome {
    /// `true` if the peer was newly inserted OR transitioned from inbound-only
    /// to outbound-dialed (caller should ensure an EasyTier connector exists).
    pub should_dial: bool,
    /// Any cold *inactive* peer(s) evicted to stay within `max_inactive`.
    pub evicted: Vec<EndpointId>,
}

/// Deterministic Multi-Generational LRU standby pool for data-plane peers.
///
/// Actively communicating peers (real `Data` traffic within `active_window`)
/// are never evicted. Only inactive tunnels (carrying no data other than
/// network overhead) count against `max_inactive` and are evicted coldest-first.
#[derive(Debug)]
pub struct MglruPeerPool {
    config: MglruConfig,
    max_seq: u64,
    last_gen_advance: Instant,
    entries: HashMap<EndpointId, PeerSlot>,
}

impl MglruPeerPool {
    pub fn new(config: MglruConfig, now: Instant) -> Self {
        Self {
            config,
            max_seq: 0,
            last_gen_advance: now,
            entries: HashMap::new(),
        }
    }

    pub fn config(&self) -> MglruConfig {
        self.config
    }

    pub fn max_inactive(&self) -> usize {
        self.config.max_inactive
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, peer: &EndpointId) -> bool {
        self.entries.contains_key(peer)
    }

    pub fn active_peers(&self) -> HashSet<EndpointId> {
        self.entries.keys().copied().collect()
    }

    /// Number of peers currently considered active at `now`.
    pub fn active_count(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|slot| self.is_slot_active(slot, now))
            .count()
    }

    /// Number of peers currently considered inactive (standby) at `now`.
    pub fn inactive_count(&self, now: Instant) -> usize {
        self.entries.len().saturating_sub(self.active_count(now))
    }

    /// Returns the tier (`0..=3`) of a tracked peer, if present.
    pub fn tier_of(&self, peer: &EndpointId) -> Option<u8> {
        self.entries.get(peer).map(PeerSlot::tier)
    }

    /// Seeds an eagerly dialed peer as inactive standby until real `Data`
    /// traffic flows on it (does not overwrite an already-tracked peer).
    pub fn seed_inactive(&mut self, peer: EndpointId, now: Instant, outbound: bool) {
        self.entries
            .entry(peer)
            .and_modify(|slot| {
                if outbound {
                    slot.outbound_dialed = true;
                }
            })
            .or_insert(PeerSlot {
                gen_seq: self.max_seq,
                refs: 0,
                last_active: now,
                has_data_activity: false,
                outbound_dialed: outbound,
            });
    }

    /// Records real `Data` activity for `peer` at `now`.
    ///
    /// Never evicts an active peer; if inactive standby tunnels exceed
    /// `max_inactive`, evicts the coldest inactive peer(s).
    pub fn touch(&mut self, peer: EndpointId, now: Instant, outbound: bool) -> TouchOutcome {
        self.maybe_advance_generation(now);

        if let Some(slot) = self.entries.get_mut(&peer) {
            let was_dialed = slot.outbound_dialed;
            slot.last_active = now;
            slot.has_data_activity = true;
            slot.refs = slot.refs.saturating_add(1);
            slot.gen_seq = self.max_seq;
            if outbound {
                slot.outbound_dialed = true;
            }
            let evicted = self.trim_inactive(now);
            return TouchOutcome {
                should_dial: outbound && !was_dialed,
                evicted,
            };
        }

        let evicted = self.trim_inactive(now);
        self.entries.insert(
            peer,
            PeerSlot {
                gen_seq: self.max_seq,
                refs: 1,
                last_active: now,
                has_data_activity: true,
                outbound_dialed: outbound,
            },
        );
        TouchOutcome {
            should_dial: outbound,
            evicted,
        }
    }

    /// Records real `Data` activity for `peer` at `now` without evicting any
    /// peers (used in eager mode so activity timestamps stay accurate across
    /// future Eager -> Lazy bundle transitions).
    pub fn record_activity_no_evict(
        &mut self,
        peer: EndpointId,
        now: Instant,
        min_interval: Duration,
    ) {
        if let Some(slot) = self.entries.get(&peer)
            && slot.has_data_activity
            && now.saturating_duration_since(slot.last_active) < min_interval
        {
            return;
        }
        self.maybe_advance_generation(now);
        self.entries
            .entry(peer)
            .and_modify(|slot| {
                slot.last_active = now;
                slot.has_data_activity = true;
                slot.refs = slot.refs.saturating_add(1);
                slot.gen_seq = self.max_seq;
            })
            .or_insert(PeerSlot {
                gen_seq: self.max_seq,
                refs: 1,
                last_active: now,
                has_data_activity: true,
                outbound_dialed: false,
            });
    }

    /// Records throttled passive data activity (ingress/egress `Data` packets),
    /// ignoring updates within `min_interval` of `last_active` for active peers
    /// to avoid per-packet counter saturation.
    pub fn touch_throttled(
        &mut self,
        peer: EndpointId,
        now: Instant,
        min_interval: Duration,
    ) -> TouchOutcome {
        if let Some(slot) = self.entries.get(&peer)
            && slot.has_data_activity
            && now.saturating_duration_since(slot.last_active) < min_interval
        {
            return TouchOutcome {
                should_dial: false,
                evicted: Vec::new(),
            };
        }
        self.touch(peer, now, false)
    }

    /// Removes a specific peer (for example on policy removal or revocation).
    pub fn remove(&mut self, peer: &EndpointId) -> bool {
        self.entries.remove(peer).is_some()
    }

    /// Retains only peers present in `allowed`, returning all removed peers.
    pub fn retain_allowed(&mut self, allowed: &HashSet<EndpointId>) -> Vec<EndpointId> {
        let removed: Vec<EndpointId> = self
            .entries
            .keys()
            .copied()
            .filter(|id| !allowed.contains(id))
            .collect();
        for id in &removed {
            self.entries.remove(id);
        }
        removed
    }

    /// Advances generations, cools idle reference counts, reaps peers idle past
    /// their tier's timeout, and trims excess inactive peers down to
    /// `max_inactive`. Actively communicating peers are never evicted.
    pub fn reap_idle(&mut self, now: Instant) -> Vec<EndpointId> {
        self.maybe_advance_generation(now);
        let mut evicted = Vec::new();
        for (&peer, slot) in &self.entries {
            if self.is_slot_active(slot, now) {
                continue;
            }
            let idle = now.saturating_duration_since(slot.last_active);
            let limit = if slot.tier() == 0 {
                self.config.cold_idle_timeout
            } else {
                self.config.idle_timeout
            };
            if idle >= limit {
                evicted.push(peer);
            }
        }
        for peer in &evicted {
            self.entries.remove(peer);
        }
        evicted.extend(self.trim_inactive(now));
        evicted
    }

    /// Evicts the coldest *inactive* peers until `inactive_count <= max_inactive`.
    /// Active peers (recent real `Data` traffic) are never evicted.
    pub fn trim_inactive(&mut self, now: Instant) -> Vec<EndpointId> {
        let mut evicted = Vec::new();
        while self.inactive_count(now) > self.config.max_inactive {
            let Some(victim) = self.select_inactive_victim(now) else {
                break;
            };
            self.entries.remove(&victim);
            evicted.push(victim);
        }
        evicted
    }

    fn is_slot_active(&self, slot: &PeerSlot, now: Instant) -> bool {
        slot.has_data_activity
            && now.saturating_duration_since(slot.last_active) < self.config.active_window
    }

    fn maybe_advance_generation(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_gen_advance);
        if elapsed < self.config.gen_interval {
            return;
        }
        let steps = (elapsed.as_nanos() / self.config.gen_interval.as_nanos().max(1)).max(1) as u64;
        self.max_seq = self.max_seq.saturating_add(steps);
        self.last_gen_advance = now;

        let shift = steps.min(7) as u32;
        for slot in self.entries.values_mut() {
            if now.saturating_duration_since(slot.last_active) >= self.config.gen_interval {
                slot.refs >>= shift;
            }
        }
    }

    fn select_inactive_victim(&self, now: Instant) -> Option<EndpointId> {
        self.entries
            .iter()
            .filter(|(_, slot)| !self.is_slot_active(slot, now))
            .min_by_key(|(_, slot)| (slot.tier(), slot.gen_seq, slot.last_active))
            .map(|(&peer, _)| peer)
    }
}

#[cfg(test)]
#[path = "mglru_tests.rs"]
mod tests;
