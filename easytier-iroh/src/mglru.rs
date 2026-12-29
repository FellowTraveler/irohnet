//! Multi-Generational LRU (MGLRU) active peer tunnel pool with refault-driven
//! adaptive sizing (4 generations × 4 frequency tiers + bounded ghost history).

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use serde::{Deserialize, Serialize};

/// Number of MGLRU aging generations (mirrors Linux MGLRU's 4-generation ring).
pub const NR_GENS: u64 = 4;

/// Default baseline active tunnel target (and `auto` mode threshold).
pub const DEFAULT_MAX_ACTIVE_TUNNELS: usize = 32;

/// Hard upper bound on adaptive MGLRU pool expansion.
pub const MAX_ADAPTIVE_TUNNEL_CEILING: usize = 1024;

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
    /// for the given permitted peer count and baseline tunnel threshold.
    pub fn is_lazy_for(self, policy_peer_count: usize, threshold: usize) -> bool {
        match self {
            Self::Eager => false,
            Self::Lazy => true,
            Self::Auto => policy_peer_count > threshold,
        }
    }
}

/// Tunable parameters for [`MglruPeerPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MglruConfig {
    pub min_active: usize,
    pub initial_active: usize,
    pub max_active: usize,
    pub idle_timeout: Duration,
    pub cold_idle_timeout: Duration,
    pub gen_interval: Duration,
    pub refault_window: Duration,
}

impl MglruConfig {
    /// Builds an adaptive [`MglruConfig`] around `base_active` and `idle_timeout`.
    pub fn from_limits(base_active: usize, idle_timeout: Duration) -> Self {
        let initial_active = base_active.max(1);
        let min_active = initial_active.min(16);
        let max_active = initial_active
            .saturating_mul(8)
            .clamp(initial_active, MAX_ADAPTIVE_TUNNEL_CEILING);
        let idle_timeout = idle_timeout.max(Duration::from_secs(2));
        Self {
            min_active,
            initial_active,
            max_active,
            idle_timeout,
            cold_idle_timeout: (idle_timeout / 3).max(Duration::from_secs(2)),
            gen_interval: (idle_timeout / (NR_GENS as u32)).max(Duration::from_secs(1)),
            refault_window: (idle_timeout / 2).max(Duration::from_secs(5)),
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

#[derive(Debug, Clone, Copy)]
struct GhostEntry {
    evicted_at: Instant,
    prev_tier: u8,
}

/// Outcome returned by [`MglruPeerPool::touch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TouchOutcome {
    /// `true` if the peer was newly inserted OR transitioned from inbound-only
    /// to outbound-dialed (caller should ensure an EasyTier connector exists).
    pub should_dial: bool,
    /// Any cold peer(s) evicted to stay within `target_active`.
    pub evicted: Vec<EndpointId>,
}

/// Deterministic adaptive Multi-Generational LRU pool for active data-plane peers.
#[derive(Debug)]
pub struct MglruPeerPool {
    config: MglruConfig,
    target_active: usize,
    max_seq: u64,
    quiet_gens: u32,
    last_gen_advance: Instant,
    entries: HashMap<EndpointId, PeerSlot>,
    ghosts: HashMap<EndpointId, GhostEntry>,
}

impl MglruPeerPool {
    pub fn new(config: MglruConfig, now: Instant) -> Self {
        Self {
            target_active: config
                .initial_active
                .clamp(config.min_active, config.max_active),
            config,
            max_seq: 0,
            quiet_gens: 0,
            last_gen_advance: now,
            entries: HashMap::new(),
            ghosts: HashMap::new(),
        }
    }

    pub fn config(&self) -> MglruConfig {
        self.config
    }

    pub fn target_active(&self) -> usize {
        self.target_active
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
    /// it was not already dialed. Expands `target_active` on warm capacity
    /// refaults and evicts the coldest MGLRU victim if above `target_active`.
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

        if let Some(ghost) = self.ghosts.remove(&peer)
            && ghost.prev_tier >= 1
            && now.saturating_duration_since(ghost.evicted_at) <= self.config.refault_window
        {
            self.quiet_gens = 0;
            let grow = (self.target_active / 4).max(2);
            self.target_active = self
                .target_active
                .saturating_add(grow)
                .min(self.config.max_active);
        }

        let mut evicted = Vec::new();
        while self.entries.len() >= self.target_active {
            let Some(victim) = self.select_eviction_victim() else {
                break;
            };
            if let Some(slot) = self.entries.remove(&victim) {
                self.record_ghost(victim, slot.tier(), now);
                evicted.push(victim);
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
        self.ghosts.remove(peer);
        self.entries.remove(peer).is_some()
    }

    /// Retains only peers present in `allowed`, returning all removed peers.
    pub fn retain_allowed(&mut self, allowed: &HashSet<EndpointId>) -> Vec<EndpointId> {
        self.ghosts.retain(|id, _| allowed.contains(id));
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

    /// Advances generations when due, cools idle reference counts, shrinks
    /// `target_active` on sustained quiet generations, and reaps peers whose
    /// idle duration exceeds their tier's timeout.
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

    /// Trims excess peers down to `target_active` (e.g. on Eager -> Lazy transition).
    pub fn trim_to_capacity(&mut self, now: Instant) -> Vec<EndpointId> {
        let mut evicted = Vec::new();
        while self.entries.len() > self.target_active {
            let Some(victim) = self.select_eviction_victim() else {
                break;
            };
            if let Some(slot) = self.entries.remove(&victim) {
                self.record_ghost(victim, slot.tier(), now);
                evicted.push(victim);
            }
        }
        evicted
    }

    fn record_ghost(&mut self, peer: EndpointId, prev_tier: u8, now: Instant) {
        let max_ghosts = self.config.max_active.saturating_mul(2).max(32);
        if self.ghosts.len() >= max_ghosts
            && !self.ghosts.contains_key(&peer)
            && let Some(oldest) = self
                .ghosts
                .iter()
                .min_by_key(|(_, g)| g.evicted_at)
                .map(|(&id, _)| id)
        {
            self.ghosts.remove(&oldest);
        }
        self.ghosts.insert(
            peer,
            GhostEntry {
                evicted_at: now,
                prev_tier,
            },
        );
    }

    fn maybe_advance_generation(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_gen_advance);
        if elapsed < self.config.gen_interval {
            return;
        }
        let steps = (elapsed.as_nanos() / self.config.gen_interval.as_nanos().max(1)).max(1) as u64;
        self.max_seq = self.max_seq.saturating_add(steps);
        self.last_gen_advance = now;

        let window = self.config.refault_window;
        self.ghosts
            .retain(|_, g| now.saturating_duration_since(g.evicted_at) <= window);

        let shift = steps.min(7) as u32;
        for slot in self.entries.values_mut() {
            if now.saturating_duration_since(slot.last_active) >= self.config.gen_interval {
                slot.refs >>= shift;
            }
        }

        if self.target_active > self.config.min_active
            && self.entries.len().saturating_mul(2) <= self.target_active
        {
            self.quiet_gens = self
                .quiet_gens
                .saturating_add(steps.min(u32::MAX as u64) as u32);
            if self.quiet_gens >= 2 {
                let shrink = (self.target_active / 4).max(1);
                self.target_active = self
                    .target_active
                    .saturating_sub(shrink)
                    .max(self.config.min_active)
                    .max(self.entries.len());
                self.quiet_gens = 0;
            }
        } else {
            self.quiet_gens = 0;
        }
    }

    fn select_eviction_victim(&self) -> Option<EndpointId> {
        self.entries
            .iter()
            .min_by_key(|(_, slot)| (slot.tier(), slot.gen_seq, slot.last_active))
            .map(|(&peer, _)| peer)
    }
}

#[cfg(test)]
#[path = "mglru_tests.rs"]
mod tests;
