use std::time::{Duration, Instant};

use iroh::SecretKey;

use super::*;

#[test]
fn active_tunnels_are_never_evicted_even_above_max_inactive() {
    let t0 = Instant::now();
    // Cap inactive standby tunnels at 4; idle_timeout = 300s (active_window = 30s).
    let cfg = MglruConfig::from_limits(4, Duration::from_secs(300));
    let mut pool = MglruPeerPool::new(cfg, t0);

    // 50 actively communicating peers all transfer real data within active_window.
    let active: Vec<EndpointId> = (0..50).map(|_| SecretKey::generate().public()).collect();
    for (i, &peer) in active.iter().enumerate() {
        let out = pool.touch(peer, t0 + Duration::from_millis(100 * i as u64), true);
        assert!(out.should_dial);
        assert!(
            out.evicted.is_empty(),
            "active peer must never be evicted regardless of max_inactive"
        );
    }

    let check_ts = t0 + Duration::from_secs(10);
    assert_eq!(pool.len(), 50);
    assert_eq!(pool.active_count(check_ts), 50);
    assert_eq!(pool.inactive_count(check_ts), 0);
    assert!(pool.reap_idle(check_ts).is_empty());
    assert_eq!(pool.len(), 50);
}

#[test]
fn inactive_tunnels_are_capped_coldest_first_while_hot_standby_and_active_survive() {
    let t0 = Instant::now();
    // Cap inactive standby tunnels at 4; idle_timeout = 300s (active_window = 30s).
    let cfg = MglruConfig::from_limits(4, Duration::from_secs(300));
    let mut pool = MglruPeerPool::new(cfg, t0);

    let hot_db = SecretKey::generate().public();
    let hot_nfs = SecretKey::generate().public();
    let live_peer = SecretKey::generate().public();

    // Repeated accesses promote hot_db and hot_nfs to tier 3.
    for i in 0..10u64 {
        let t = t0 + Duration::from_secs(i);
        pool.touch(hot_db, t, true);
        pool.touch(hot_nfs, t, true);
    }
    assert_eq!(pool.tier_of(&hot_db), Some(3));
    assert_eq!(pool.tier_of(&hot_nfs), Some(3));

    // 10 one-shot cold scan peers touch once around t0 + 10s.
    let scanned: Vec<EndpointId> = (0..10).map(|_| SecretKey::generate().public()).collect();
    for (i, &p) in scanned.iter().enumerate() {
        pool.touch(
            p,
            t0 + Duration::from_secs(10) + Duration::from_millis(50 * i as u64),
            true,
        );
    }

    // Advance past active_window (30s) so hot_db, hot_nfs, and all 10 scanned
    // peers are now inactive, while live_peer becomes active at t0 + 45s.
    // Touching live_peer immediately trims ONLY inactive peers down to max_inactive = 4;
    // hot_db and hot_nfs (tier 3) survive in standby, and 8 cold tier-0 peers are evicted.
    let t_reap = t0 + Duration::from_secs(45);
    let out = pool.touch(live_peer, t_reap, true);
    assert_eq!(out.evicted.len(), 8);
    assert!(!out.evicted.contains(&live_peer));
    assert!(!out.evicted.contains(&hot_db));
    assert!(!out.evicted.contains(&hot_nfs));
    assert!(pool.reap_idle(t_reap).is_empty());
    assert_eq!(pool.active_count(t_reap), 1);
    assert_eq!(pool.inactive_count(t_reap), 4);
    assert!(pool.contains(&live_peer));
    assert!(pool.contains(&hot_db));
    assert!(pool.contains(&hot_nfs));
}

#[test]
fn max_inactive_zero_closes_tunnels_as_soon_as_they_go_inactive() {
    let t0 = Instant::now();
    let cfg = MglruConfig::from_limits(0, Duration::from_secs(120));
    let mut pool = MglruPeerPool::new(cfg, t0);

    let p_active = SecretKey::generate().public();
    let p_idle = SecretKey::generate().public();
    pool.touch(p_idle, t0, true);
    // p_active starts communicating halfway through p_idle's active_window (so neither is inactive yet).
    pool.touch(p_active, t0 + cfg.active_window / 2, true);
    assert_eq!(pool.len(), 2);

    // Once p_idle passes active_window (while p_active is still active), reap_idle closes p_idle.
    let evicted = pool.reap_idle(t0 + cfg.active_window + Duration::from_secs(1));
    assert_eq!(evicted, vec![p_idle]);
    assert!(pool.contains(&p_active));
    assert_eq!(pool.len(), 1);
}

#[test]
fn mglru_reaps_cold_peers_faster_than_hot_peers_and_eventually_cools_hot_peers() {
    let t0 = Instant::now();
    let cfg = MglruConfig::from_limits(8, Duration::from_secs(90));
    let mut pool = MglruPeerPool::new(cfg, t0);

    let hot = SecretKey::generate().public();
    let cold = SecretKey::generate().public();

    for i in 0..8u64 {
        pool.touch(hot, t0 + Duration::from_secs(i), true);
    }
    pool.touch(cold, t0 + Duration::from_secs(7), true);
    assert_eq!(pool.tier_of(&hot), Some(3));
    assert_eq!(pool.tier_of(&cold), Some(0));

    // After cold_idle_timeout (30s) + 1s: cold is reaped, hot stays in warm standby.
    let evicted_early = pool.reap_idle(t0 + Duration::from_secs(38));
    assert_eq!(evicted_early, vec![cold]);
    assert!(pool.contains(&hot));

    // After full idle_timeout (90s) of inactivity: hot cools and is cleanly reaped.
    let evicted_late = pool.reap_idle(t0 + Duration::from_secs(100));
    assert_eq!(evicted_late, vec![hot]);
    assert!(pool.is_empty());
}

#[test]
fn inbound_peer_promotes_to_outbound_dial_when_local_traffic_starts() {
    let t0 = Instant::now();
    let cfg = MglruConfig::from_limits(4, Duration::from_secs(60));
    let mut pool = MglruPeerPool::new(cfg, t0);
    let peer = SecretKey::generate().public();

    let inbound = pool.touch(peer, t0, false);
    assert!(!inbound.should_dial);
    assert!(pool.contains(&peer));

    let throttled = pool.touch_throttled(
        peer,
        t0 + Duration::from_millis(100),
        Duration::from_millis(250),
    );
    assert!(!throttled.should_dial);
    assert_eq!(pool.tier_of(&peer), Some(0));

    let outbound = pool.touch(peer, t0 + Duration::from_secs(1), true);
    assert!(outbound.should_dial);
    assert_eq!(pool.tier_of(&peer), Some(1));

    let repeat = pool.touch(peer, t0 + Duration::from_secs(2), true);
    assert!(!repeat.should_dial);
}

#[test]
fn eager_seeded_peers_start_inactive_and_trim_preserves_active_peers() {
    let t0 = Instant::now();
    let cfg = MglruConfig::from_limits(2, Duration::from_secs(120));
    let mut pool = MglruPeerPool::new(cfg, t0);

    let active_peer = SecretKey::generate().public();
    let idle_peers: Vec<EndpointId> = (0..5).map(|_| SecretKey::generate().public()).collect();
    pool.seed_inactive(active_peer, t0, true);
    for &p in &idle_peers {
        pool.seed_inactive(p, t0, true);
    }
    assert_eq!(pool.active_count(t0), 0);
    assert_eq!(pool.inactive_count(t0), 6);

    // Real data flows to active_peer while still in eager mode (no eviction yet);
    // transitioning to lazy mode calls trim_inactive and keeps active_peer + 2 inactive peers.
    pool.record_activity_no_evict(
        active_peer,
        t0 + Duration::from_secs(1),
        Duration::from_millis(250),
    );
    let evicted = pool.trim_inactive(t0 + Duration::from_secs(1));
    assert_eq!(evicted.len(), 3);
    assert!(pool.contains(&active_peer));
    assert_eq!(pool.active_count(t0 + Duration::from_secs(1)), 1);
    assert_eq!(pool.inactive_count(t0 + Duration::from_secs(1)), 2);
}

#[test]
fn tunnel_pool_mode_auto_switches_above_max_inactive() {
    assert!(!TunnelPoolMode::Eager.is_lazy_for(1000, 32));
    assert!(TunnelPoolMode::Lazy.is_lazy_for(1, 32));
    assert!(!TunnelPoolMode::Auto.is_lazy_for(32, 32));
    assert!(TunnelPoolMode::Auto.is_lazy_for(33, 32));
    assert!(TunnelPoolMode::Auto.is_lazy_for(1, 0));
    assert!(!TunnelPoolMode::Auto.is_lazy_for(0, 0));
}
