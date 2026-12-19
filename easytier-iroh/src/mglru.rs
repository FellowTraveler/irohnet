//! Multi-Generational LRU (MGLRU) active peer tunnel pool.
//!
//! Tracks active data-plane peers across `NR_GENS` generations and `NR_TIERS`
//! frequency tiers so:
//! - One-off accesses (scans, health checks, accidental pings to offline nodes)
//!   enter tier 0 (cold) and evict first under capacity pressure or after a
//!   shorter `cold_idle_timeout`, preventing working-set scan pollution.
//! - Frequently accessed peers promote across tiers (`1..=3`) and stay warm
//!   until they age out after the full `idle_timeout`.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use serde::{Deserialize, Serialize};

/// Number of MGLRU aging generations (mirrors Linux MGLRU's 4-generation ring).
pub const NR_GENS: u64 = 4;

/// Default maximum concurrent active data-plane tunnels in MGLRU / auto mode.
pub const DEFAULT_MAX_ACTIVE_TUNNELS: usize = 32;

/// Default idle teardown timeout (seconds) for warm/hot data-plane tunnels.
pub const DEFAULT_IDLE_TUNNEL_TIMEOUT_SECS: u64 = 300;

/// Minimum allowed idle teardown timeout (seconds) to avoid thrashing handshakes.
pub const MIN_IDLE_TUNNEL_TIMEOUT_SECS: u64 = 10;

/// Data-plane tunnel lifecycle mode configured in `node.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelPoolMode {
    /// Stay eager while `policy_peers.len() <= max_active_tunnels`, and switch
    /// automatically to on-demand lazy dialing + MGLRU eviction above that cap.
    #[default]
    Auto,
    /// Always dial all policy-permitted peers eagerly at startup.
    Eager,
    /// Always dial policy-permitted peers on demand (first packet) and tear
    /// down idle/evicted tunnels via MGLRU.
    Lazy,
}

impl TunnelPoolMode {
    /// Returns whether on-demand lazy dialing + MGLRU eviction should be active
    /// for the given permitted peer count and tunnel capacity.
    pub fn is_lazy_for(self, policy_peer_count: usize, max_active_tunnels: usize) -> bool {
        match self {
            Self::Eager => false,
            Self::Lazy => true,
            Self::Auto => policy_peer_count > max_active_tunnels,
        }
    }
}

/// Tunable parameters for [`MglruPeerPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MglruConfig {
    pub max_active: usize,
    pub idle_timeout: Duration,
    pub cold_idle_timeout: Duration,
    pub gen_interval: Duration,
}

impl MglruConfig {
    /// Builds an [`MglruConfig`] from `max_active` and `idle_timeout`, deriving
    /// `cold_idle_timeout = idle_timeout / 3` (clamped to `>= 2s`) and
    /// `gen_interval = idle_timeout / NR_GENS` (clamped to `>= 1s`).
    pub fn from_limits(max_active: usize, idle_timeout: Duration) -> Self {
        let cold_idle_timeout = (idle_timeout / 3).max(Duration::from_secs(2));
        let gen_interval = (idle_timeout / (NR_GENS as u32)).max(Duration::from_secs(1));
        Self {
            max_active: max_active.max(1),
            idle_timeout: idle_timeout.max(Duration::from_secs(2)),
            cold_idle_timeout,
            gen_interval,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerSlot {
    gen_seq: u64,
    refs: u8,
    last_active: Instant,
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
    /// Any cold peer(s) evicted to stay within `max_active`.
    pub evicted: Vec<EndpointId>,
}

/// Deterministic Multi-Generational LRU pool for active data-plane peers.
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

    /// Returns the tier (`0..=3`) of a tracked peer, if present.
    pub fn tier_of(&self, peer: &EndpointId) -> Option<u8> {
        self.entries.get(peer).map(PeerSlot::tier)
    }

    /// Records data-plane activity for `peer` at `now`.
    ///
    /// When `outbound` is `true` (triggered by an outbound TUN packet), ensures
    /// the peer is marked `outbound_dialed` and signals `should_dial = true` if
    /// it was not already dialed. Evicts the coldest MGLRU victim if capacity
    /// is exceeded.
    pub fn touch(&mut self, peer: EndpointId, now: Instant, outbound: bool) -> TouchOutcome {
        self.maybe_advance_generation(now);

        if let Some(slot) = self.entries.get_mut(&peer) {
            let was_dialed = slot.outbound_dialed;
            slot.last_active = now;
            slot.refs = slot.refs.saturating_add(1);
            slot.gen_seq = self.max_seq;
            if outbound {
                slot.outbound_dialed = true;
            }
            return TouchOutcome {
                should_dial: outbound && !was_dialed,
                evicted: Vec::new(),
            };
        }

        let mut evicted = Vec::new();
        while self.entries.len() >= self.config.max_active {
            if let Some(victim) = self.select_eviction_victim() {
                self.entries.remove(&victim);
                evicted.push(victim);
            } else {
                break;
            }
        }

        self.entries.insert(
            peer,
            PeerSlot {
                gen_seq: self.max_seq,
                refs: 1,
                last_active: now,
                outbound_dialed: outbound,
            },
        );
        TouchOutcome {
            should_dial: outbound,
            evicted,
        }
    }

    /// Records throttled passive activity (e.g. steady-state ingress/egress data
    /// packets): ignores updates within `min_interval` of `last_active` for
    /// already-tracked peers to avoid per-packet counter saturation.
    pub fn touch_throttled(
        &mut self,
        peer: EndpointId,
        now: Instant,
        min_interval: Duration,
    ) -> TouchOutcome {
        if let Some(slot) = self.entries.get(&peer)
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

    /// Advances generations when due, cools idle reference counts, and reaps
    /// peers whose idle duration exceeds their tier's timeout (`cold_idle_timeout`
    /// for tier 0; `idle_timeout` for tiers `1..=3`).
    pub fn reap_idle(&mut self, now: Instant) -> Vec<EndpointId> {
        self.maybe_advance_generation(now);
        let mut evicted = Vec::new();
        for (&peer, slot) in &self.entries {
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
        evicted
    }

    /// Trims excess peers down to `max_active` (e.g. on Eager -> Lazy transition).
    pub fn trim_to_capacity(&mut self) -> Vec<EndpointId> {
        let mut evicted = Vec::new();
        while self.entries.len() > self.config.max_active {
            let Some(victim) = self.select_eviction_victim() else {
                break;
            };
            self.entries.remove(&victim);
            evicted.push(victim);
        }
        evicted
    }

    fn maybe_advance_generation(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_gen_advance);
        if elapsed < self.config.gen_interval {
            return;
        }
        let steps = (elapsed.as_nanos() / self.config.gen_interval.as_nanos()).max(1) as u64;
        self.max_seq = self.max_seq.saturating_add(steps);
        self.last_gen_advance = now;

        // Cool peers that were not touched in the last generation so formerly hot
        // peers decay smoothly rather than staying pinned forever.
        let shift = steps.min(7) as u32;
        for slot in self.entries.values_mut() {
            if now.saturating_duration_since(slot.last_active) >= self.config.gen_interval {
                slot.refs >>= shift;
            }
        }
    }

    fn select_eviction_victim(&self) -> Option<EndpointId> {
        // Evict lowest tier first (tier 0 cold/one-shot peers before warm/hot),
        // breaking ties by oldest generation and oldest `last_active` timestamp.
        self.entries
            .iter()
            .min_by_key(|(_, slot)| (slot.tier(), slot.gen_seq, slot.last_active))
            .map(|(&peer, _)| peer)
    }
}

#[cfg(test)]
#[path = "mglru_tests.rs"]
mod tests;
