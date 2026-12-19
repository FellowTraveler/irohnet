//! Kademlia XOR-bucket neighbor selection for scalable $O(\log N)$ bundle gossip.
//!
//! Because every enrolled [`EndpointId`] is a uniformly distributed 256-bit
//! Ed25519 public key and the signed bundle already distributes full membership,
//! we do not need DHT routing. Partitioning peers by `XOR(local_id, peer_id)`
//! leading-zero prefix buckets and picking `k` healthy peers per bucket yields
//! a balanced, partition-resistant overlay with $O(\log N)$ degree and diameter.

use std::collections::BTreeMap;

use iroh::EndpointId;
use rand::seq::SliceRandom as _;

/// Healthy peers selected per populated Kademlia XOR prefix bucket.
pub(super) const KADEMLIA_BUCKET_K: usize = 2;

/// Extra random anti-entropy peer(s) selected outside Kademlia buckets per round.
pub(super) const PERIODIC_RANDOM_PEERS: usize = 1;
pub(super) const FORCED_RANDOM_PEERS: usize = 2;

/// Returns the 32-byte XOR distance between `a` and `b`.
pub fn xor_distance(a: EndpointId, b: EndpointId) -> [u8; 32] {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = ab[i] ^ bb[i];
    }
    out
}

/// Returns the Kademlia prefix bucket (`0..=255`, count of leading zero bits in
/// `XOR(a, b)`), or `None` when `a == b`.
pub fn xor_bucket(a: EndpointId, b: EndpointId) -> Option<u8> {
    let dist = xor_distance(a, b);
    let mut zeros: u32 = 0;
    for byte in dist {
        if byte == 0 {
            zeros += 8;
        } else {
            zeros += byte.leading_zeros();
            return u8::try_from(zeros).ok();
        }
    }
    None
}

/// Selects a balanced $O(\log N)$ subset of gossip targets from `candidates`:
/// - Partitions remote candidates into Kademlia XOR prefix buckets.
/// - Within each bucket, picks up to `k_per_bucket` closest peers, falling back
///   past backed-off peers to healthy peers in the same bucket.
/// - When `force` is `false` (periodic anti-entropy), backed-off peers are
///   skipped; when `force` is `true` (new bundle serial), healthy peers are
///   prioritized first and backed-off peers fill any remaining bucket slots.
/// - Adds up to `random_extra` additional peers from the unselected remainder.
pub fn select_gossip_targets<F>(
    local_id: EndpointId,
    candidates: &[EndpointId],
    k_per_bucket: usize,
    random_extra: usize,
    force: bool,
    is_backed_off: F,
) -> Vec<EndpointId>
where
    F: Fn(&EndpointId) -> bool,
{
    if candidates.is_empty() || (k_per_bucket == 0 && random_extra == 0) {
        return Vec::new();
    }

    let mut buckets: BTreeMap<u8, Vec<(bool, [u8; 32], EndpointId)>> = BTreeMap::new();
    for &peer in candidates {
        let Some(bucket) = xor_bucket(local_id, peer) else {
            continue;
        };
        let backed_off = is_backed_off(&peer);
        if !force && backed_off {
            continue;
        }
        buckets
            .entry(bucket)
            .or_default()
            .push((backed_off, xor_distance(local_id, peer), peer));
    }

    let mut selected = Vec::new();
    let mut healthy_remainder = Vec::new();
    let mut backed_off_remainder = Vec::new();

    for entries in buckets.values_mut() {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (idx, &(backed_off, _, peer)) in entries.iter().enumerate() {
            if idx < k_per_bucket {
                selected.push(peer);
            } else if backed_off {
                backed_off_remainder.push(peer);
            } else {
                healthy_remainder.push(peer);
            }
        }
    }

    if random_extra > 0 {
        let mut rng = rand::thread_rng();
        let healthy_take = random_extra.min(healthy_remainder.len());
        selected.extend(
            healthy_remainder
                .choose_multiple(&mut rng, healthy_take)
                .copied(),
        );
        let still_needed = random_extra.saturating_sub(healthy_take);
        if force && still_needed > 0 && !backed_off_remainder.is_empty() {
            let extra_take = still_needed.min(backed_off_remainder.len());
            selected.extend(
                backed_off_remainder
                    .choose_multiple(&mut rng, extra_take)
                    .copied(),
            );
        }
    }

    selected
}

#[cfg(test)]
mod tests {
    use std::collections::{HashSet, VecDeque};

    use iroh::SecretKey;

    use super::*;

    fn gen_ids(count: usize) -> Vec<EndpointId> {
        (0..count).map(|_| SecretKey::generate().public()).collect()
    }

    #[test]
    fn xor_bucket_is_symmetric_and_none_for_self() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        assert_eq!(xor_bucket(a, a), None);
        assert_eq!(xor_bucket(a, b), xor_bucket(b, a));
        assert!(xor_bucket(a, b).is_some());
    }

    #[test]
    fn small_mesh_selects_all_healthy_peers() {
        let ids = gen_ids(4);
        let local = ids[0];
        let peers = &ids[1..];
        let chosen = select_gossip_targets(local, peers, 2, 1, false, |_| false);
        let chosen_set: HashSet<_> = chosen.into_iter().collect();
        assert_eq!(chosen_set, peers.iter().copied().collect());
    }

    #[test]
    fn backed_off_peer_falls_back_to_next_closest_in_same_bucket() {
        let local = SecretKey::generate().public();
        // Collect two peers that land in the same XOR bucket.
        let mut by_bucket: BTreeMap<u8, Vec<EndpointId>> = BTreeMap::new();
        let mut pair = None;
        for _ in 0..256 {
            let cand = SecretKey::generate().public();
            let Some(b) = xor_bucket(local, cand) else {
                continue;
            };
            let list = by_bucket.entry(b).or_default();
            list.push(cand);
            if list.len() == 2 {
                pair = Some((list[0], list[1]));
                break;
            }
        }
        let (p1, p2) = pair.expect("should find two peers in same XOR bucket");
        let (closest, backup) = if xor_distance(local, p1) < xor_distance(local, p2) {
            (p1, p2)
        } else {
            (p2, p1)
        };

        // Healthy: picks closest when k=1.
        let chosen = select_gossip_targets(local, &[closest, backup], 1, 0, false, |_| false);
        assert_eq!(chosen, vec![closest]);

        // Closest backed off: falls back to backup in the same bucket.
        let chosen_fb =
            select_gossip_targets(local, &[closest, backup], 1, 0, false, |id| *id == closest);
        assert_eq!(chosen_fb, vec![backup]);

        // Forced push still prioritizes healthy backup first when k=1.
        let chosen_force =
            select_gossip_targets(local, &[closest, backup], 1, 0, true, |id| *id == closest);
        assert_eq!(chosen_force, vec![backup]);

        // Forced push fills up to k=2 with the backed-off peer after the healthy peer.
        let chosen_force_2 =
            select_gossip_targets(local, &[closest, backup], 2, 0, true, |id| *id == closest);
        assert_eq!(chosen_force_2, vec![backup, closest]);
    }

    #[test]
    fn kademlia_overlay_stays_logarithmic_and_unpartitioned_at_128_nodes() {
        let ids = gen_ids(128);
        let mut adj: Vec<Vec<usize>> = Vec::with_capacity(ids.len());
        let index_of: std::collections::HashMap<EndpointId, usize> =
            ids.iter().enumerate().map(|(i, &id)| (id, i)).collect();

        for (i, &local) in ids.iter().enumerate() {
            let chosen = select_gossip_targets(local, &ids, KADEMLIA_BUCKET_K, 0, false, |_| false);
            assert!(
                chosen.len() <= 28,
                "node {i} selected too many peers ({}) for 128-node Kademlia overlay",
                chosen.len()
            );
            adj.push(chosen.into_iter().map(|id| index_of[&id]).collect());
        }

        // BFS from node 0 must reach all 128 nodes in O(log N) hops with zero partitions.
        let mut dist = vec![None::<usize>; ids.len()];
        let mut q = VecDeque::new();
        dist[0] = Some(0);
        q.push_back(0);
        while let Some(u) = q.pop_front() {
            let d = dist[u].unwrap();
            for &v in &adj[u] {
                if dist[v].is_none() {
                    dist[v] = Some(d + 1);
                    q.push_back(v);
                }
            }
        }
        assert!(
            dist.iter().all(Option::is_some),
            "pure Kademlia overlay partitioned a 128-node mesh"
        );
        let max_hops = dist.into_iter().flatten().max().unwrap_or(0);
        assert!(
            max_hops <= 6,
            "expected logarithmic diameter <= 6 hops, got {max_hops}"
        );

        // Even with 30% of nodes offline/backed-off, bucket fallback keeps all online nodes connected.
        let offline: HashSet<EndpointId> = ids.iter().skip(90).copied().collect();
        let online_ids: Vec<EndpointId> = ids.iter().take(90).copied().collect();
        let mut online_adj: Vec<Vec<usize>> = Vec::with_capacity(online_ids.len());
        for &local in &online_ids {
            let chosen = select_gossip_targets(local, &ids, KADEMLIA_BUCKET_K, 0, false, |id| {
                offline.contains(id)
            });
            assert!(chosen.iter().all(|id| !offline.contains(id)));
            online_adj.push(chosen.into_iter().map(|id| index_of[&id]).collect());
        }
        let mut visited = vec![false; online_ids.len()];
        let mut oq = VecDeque::new();
        visited[0] = true;
        oq.push_back(0);
        while let Some(u) = oq.pop_front() {
            for &v in &online_adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    oq.push_back(v);
                }
            }
        }
        assert!(
            visited.iter().all(|&v| v),
            "Kademlia overlay with 30% offline nodes partitioned the remaining online nodes"
        );
    }
}
