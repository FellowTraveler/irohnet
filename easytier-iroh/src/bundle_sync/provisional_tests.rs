use super::*;
use iroh::SecretKey;

#[test]
fn provisional_gate_enforces_in_flight_dedup_and_cooldown_expiry() {
    let gate = ProvisionalGate::default();
    let peer = SecretKey::generate().public();
    let t0 = Instant::now();

    let p1 = gate.check_and_reserve(peer, None, t0).unwrap();
    assert_eq!(
        gate.check_and_reserve(peer, None, t0).unwrap_err(),
        ReserveReject::Busy
    );
    drop(p1);
    gate.release(&peer);

    gate.record_failure(peer, t0);
    assert!(gate.is_in_cooldown(&peer, t0 + Duration::from_secs(1)));
    assert_eq!(
        gate.check_and_reserve(peer, None, t0 + Duration::from_secs(10))
            .unwrap_err(),
        ReserveReject::Cooldown
    );

    let after = t0 + PROVISIONAL_COOLDOWN + Duration::from_secs(1);
    assert!(!gate.is_in_cooldown(&peer, after));
    let p2 = gate.check_and_reserve(peer, None, after).unwrap();
    drop(p2);
    gate.release(&peer);
}

#[test]
fn provisional_gate_enforces_per_ip_rate_limit_across_rotating_peer_ids() {
    let gate = ProvisionalGate::default();
    let t0 = Instant::now();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    for _ in 0..(PER_IP_RATE_MAX_BURST as usize) {
        let peer = SecretKey::generate().public();
        let permit = gate.check_and_reserve(peer, Some(ip), t0).unwrap();
        drop(permit);
        gate.release(&peer);
    }
    let extra = SecretKey::generate().public();
    assert_eq!(
        gate.check_and_reserve(extra, Some(ip), t0).unwrap_err(),
        ReserveReject::Busy
    );
    let other_ip: IpAddr = "203.0.113.6".parse().unwrap();
    let ok = gate.check_and_reserve(extra, Some(other_ip), t0).unwrap();
    drop(ok);
    gate.release(&extra);
}

#[test]
fn provisional_gate_bounds_cooldown_map_and_rate_limits_bursts() {
    let gate = ProvisionalGate::default();
    let t0 = Instant::now();

    for i in 0..(MAX_COOLDOWN_ENTRIES + 32) {
        let peer = SecretKey::generate().public();
        gate.record_failure(peer, t0 + Duration::from_millis(i as u64));
    }
    assert!(
        gate.cooldowns.lock().unwrap().len() <= MAX_COOLDOWN_ENTRIES,
        "cooldown map exceeded hard bound"
    );

    let mut bucket = TokenBucket::new(t0);
    for _ in 0..(RATE_MAX_BURST as usize) {
        assert!(bucket.take(t0));
    }
    assert!(
        !bucket.take(t0),
        "burst above RATE_MAX_BURST must be rejected"
    );
    assert!(
        bucket.take(t0 + Duration::from_secs(1)),
        "bucket should refill after 1 second"
    );
}
