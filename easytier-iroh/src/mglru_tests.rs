use std::time::{Duration, Instant};

use iroh::SecretKey;

use super::*;

#[test]
fn mglru_protects_hot_working_set_from_one_shot_scan_pollution() {
    let t0 = Instant::now();
    let cfg = MglruConfig::from_limits(4, Duration::from_secs(300));
    let mut pool = MglruPeerPool::new(cfg, t0);

    let hot_db = SecretKey::generate().public();
    let hot_nfs = SecretKey::generate().public();

    // Repeated accesses across generations promote hot_db and hot_nfs to tier 3.
    for i in 0..10u64 {
        let t = t0 + Duration::from_secs(i);
        pool.touch(hot_db, t, true);
        pool.touch(hot_nfs, t, true);
    }
    assert_eq!(pool.tier_of(&hot_db), Some(3));
    assert_eq!(pool.tier_of(&hot_nfs), Some(3));

    // A burst of 20 one-shot scanned peers (tier 0) must evict only other tier-0 peers.
    for i in 0..20u64 {
        let scanner_target = SecretKey::generate().public();
        let out = pool.touch(scanner_target, t0 + Duration::from_secs(20 + i), true);
        assert!(out.should_dial);
        assert!(
            !out.evicted.contains(&hot_db) && !out.evicted.contains(&hot_nfs),
            "scan burst evicted hot working-set peer!"
        );
    }

    assert_eq!(pool.len(), 4);
    assert!(pool.contains(&hot_db));
    assert!(pool.contains(&hot_nfs));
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

    // After cold_idle_timeout (30s) + 1s: cold is reaped, hot stays alive!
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

    // Inbound traffic registers the peer without scheduling an outbound dial.
    let inbound = pool.touch(peer, t0, false);
    assert!(!inbound.should_dial);
    assert!(pool.contains(&peer));

    // Throttled passive touch within 250ms is a no-op.
    let throttled = pool.touch_throttled(
        peer,
        t0 + Duration::from_millis(100),
        Duration::from_millis(250),
    );
    assert!(!throttled.should_dial);
    assert_eq!(pool.tier_of(&peer), Some(0));

    // Subsequent outbound touch promotes to outbound-dialed.
    let outbound = pool.touch(peer, t0 + Duration::from_secs(1), true);
    assert!(outbound.should_dial);
    assert_eq!(pool.tier_of(&peer), Some(1));

    // Repeated outbound touch does not re-trigger dial.
    let repeat = pool.touch(peer, t0 + Duration::from_secs(2), true);
    assert!(!repeat.should_dial);
}

#[test]
fn tunnel_pool_mode_auto_switches_above_capacity() {
    assert!(!TunnelPoolMode::Eager.is_lazy_for(1000, 32));
    assert!(TunnelPoolMode::Lazy.is_lazy_for(1, 32));
    assert!(!TunnelPoolMode::Auto.is_lazy_for(32, 32));
    assert!(TunnelPoolMode::Auto.is_lazy_for(33, 32));
}

#[test]
fn mglru_auto_grows_on_warm_refaults_ignores_cold_scans_and_shrinks_when_quiet() {
    let t0 = Instant::now();
    // Base target = 4, min_active = 4, max_active ceiling = 32, idle = 60s (gen = 15s, refault_window = 30s).
    let cfg = MglruConfig::from_limits(4, Duration::from_secs(60));
    let mut pool = MglruPeerPool::new(cfg, t0);
    assert_eq!(pool.target_active(), 4);

    // 1. One-shot cold scan burst (tier 0) must NOT inflate target_active even if a cold peer repeats.
    let scanned: Vec<EndpointId> = (0..12).map(|_| SecretKey::generate().public()).collect();
    for (i, &p) in scanned.iter().enumerate() {
        pool.touch(p, t0 + Duration::from_millis(100 * i as u64), true);
    }
    // Re-touching an evicted tier-0 peer is NOT a warm refault.
    pool.touch(scanned[0], t0 + Duration::from_secs(2), true);
    assert_eq!(
        pool.target_active(),
        4,
        "cold tier-0 scan churn must never grow MGLRU target_active"
    );

    // 2. Genuine busy server working set: 10 warm peers repeatedly communicating exceed target=4.
    let t1 = t0 + Duration::from_secs(5);
    let busy_clients: Vec<EndpointId> = (0..10).map(|_| SecretKey::generate().public()).collect();
    for round in 0..4u64 {
        for (i, &client) in busy_clients.iter().enumerate() {
            let ts = t1 + Duration::from_millis(round * 2000 + i as u64 * 50);
            // Two accesses per round make each client warm (tier >= 1) before capacity pressure evicts it.
            pool.touch(client, ts, false);
            pool.touch(client, ts + Duration::from_millis(10), false);
        }
    }
    assert!(
        pool.target_active() >= 10,
        "warm refaults should auto-grow target_active to hold the 10-client working set (got {})",
        pool.target_active()
    );
    assert!(pool.target_active() <= cfg.max_active);
    assert_eq!(pool.len(), 10);

    // 3. After all clients go quiet and reap, sustained quiet generations shrink target_active back to floor.
    let t_idle = t1 + Duration::from_secs(90);
    let reaped = pool.reap_idle(t_idle);
    assert_eq!(reaped.len(), 10);
    assert!(pool.is_empty());

    let grown = pool.target_active();
    // Advance across multiple quiet generations (gen_interval = 15s, shrinks every 2 quiet gens).
    for step in 1..=10u64 {
        pool.reap_idle(t_idle + Duration::from_secs(step * 30));
    }
    assert!(pool.target_active() < grown);
    assert_eq!(pool.target_active(), cfg.min_active);
}
