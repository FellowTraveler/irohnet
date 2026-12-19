//! Dynamic binary-trie Kademlia XOR-bucket selection for $O(\log N)$ bundle gossip.
//!
//! Because every enrolled [`EndpointId`] is a uniformly distributed 256-bit
//! Ed25519 public key and the signed bundle already distributes total membership
//! size `N`, each node recursively splits only the binary prefix subtree
//! containing `local_id` until that local subtree holds `<= k` peers, where
//! `k` is dynamically derived from the known network size `N` and logarithmic
//! connection budget `C = ceil(3 * ln(N))`.
//!
//! Unlike rank-only slicing (which can partition along MSB `0`/`1` imbalances
//! when the larger half exceeds a power-of-two slice boundary), binary prefix
//! splitting guarantees every node crosses every populated prefix bit boundary
//! while eliminating sparse tail buckets.

use iroh::EndpointId;
use rand::seq::SliceRandom as _;

/// Extra random anti-entropy peer(s) selected outside trie buckets per round.
pub(super) const PERIODIC_RANDOM_PEERS: usize = 1;
pub(super) const FORCED_RANDOM_PEERS: usize = 2;

/// Computes an optimal per-bucket fanout `k` from the known total network
/// membership size `N` (including self) targeting a logarithmic budget
/// `C = ceil(3 * ln(N))`: `k = max(2, ceil(C / log2(N)))`, stepping up cleanly
/// for large networks (`2` under 256 nodes, `3` for 256..=4095, `4` for 4096+).
pub fn optimal_bucket_k(network_size: usize) -> usize {
    if network_size <= 2 {
        return 2;
    }
    let n = network_size as f64;
    let budget = (3.0 * n.ln()).ceil();
    let depth = n.log2().max(1.0);
    let dyn_k = (budget / depth).ceil() as usize;
    let size_floor = match network_size {
        0..=255 => 2,
        256..=4095 => 3,
        _ => 4,
    };
    dyn_k.max(size_floor)
}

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

fn bit_at(id: EndpointId, bit_index: usize) -> bool {
    let byte = id.as_bytes()[bit_index / 8];
    let shift = 7 - (bit_index % 8);
    ((byte >> shift) & 1) != 0
}

/// Selects a balanced $O(\log N)$ subset of gossip targets from `candidates`
/// using dynamic binary prefix-trie splitting around `local_id`:
/// - Starts with all remote candidates in the root subtree.
/// - Splits the subtree containing `local_id` on bit `0, 1, 2, ...` until the
///   local subtree has `<= k_per_bucket` peers.
/// - From every non-empty sibling subtree along the path (plus the final local
///   subtree), picks up to `k_per_bucket` closest peers by XOR distance,
///   prioritizing healthy (`!is_backed_off`) peers: skips backed-off peers when
///   `force == false`, and uses them only to fill remaining slots when
///   `force == true`.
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

    let mut local_subtree: Vec<(bool, [u8; 32], EndpointId)> = candidates
        .iter()
        .copied()
        .filter(|&peer| peer != local_id)
        .filter_map(|peer| {
            let backed_off = is_backed_off(&peer);
            if !force && backed_off {
                return None;
            }
            Some((backed_off, xor_distance(local_id, peer), peer))
        })
        .collect();

    let mut buckets: Vec<Vec<(bool, [u8; 32], EndpointId)>> = Vec::new();
    if k_per_bucket == 0 {
        if !local_subtree.is_empty() {
            buckets.push(local_subtree);
        }
    } else {
        let mut bit = 0usize;
        while local_subtree.len() > k_per_bucket && bit < 256 {
            let local_bit = bit_at(local_id, bit);
            let mut next_local = Vec::new();
            let mut sibling = Vec::new();
            for entry in local_subtree {
                if bit_at(entry.2, bit) == local_bit {
                    next_local.push(entry);
                } else {
                    sibling.push(entry);
                }
            }
            if !sibling.is_empty() {
                buckets.push(sibling);
            }
            local_subtree = next_local;
            bit += 1;
        }
        if !local_subtree.is_empty() {
            buckets.push(local_subtree);
        }
    }

    let mut selected = Vec::new();
    let mut healthy_remainder = Vec::new();
    let mut backed_off_remainder = Vec::new();

    for mut bucket in buckets {
        bucket.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (idx, &(backed_off, _, peer)) in bucket.iter().enumerate() {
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
    use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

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
    fn backed_off_peer_falls_back_to_next_closest_in_same_trie_bucket() {
        let local = SecretKey::generate().public();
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

        let chosen = select_gossip_targets(local, &[closest, backup], 1, 0, false, |_| false);
        assert_eq!(chosen, vec![closest]);

        let chosen_fb =
            select_gossip_targets(local, &[closest, backup], 1, 0, false, |id| *id == closest);
        assert_eq!(chosen_fb, vec![backup]);

        let chosen_force =
            select_gossip_targets(local, &[closest, backup], 1, 0, true, |id| *id == closest);
        assert_eq!(chosen_force, vec![backup]);

        let chosen_force_2 =
            select_gossip_targets(local, &[closest, backup], 2, 0, true, |id| *id == closest);
        assert_eq!(chosen_force_2, vec![backup, closest]);
    }

    #[test]
    fn dynamic_trie_overlay_stays_logarithmic_and_unpartitioned_across_trials() {
        for trial in 0..10 {
            let ids = gen_ids(128);
            let k = optimal_bucket_k(ids.len());
            let index_of: HashMap<EndpointId, usize> =
                ids.iter().enumerate().map(|(i, &id)| (id, i)).collect();
            let mut adj: Vec<Vec<usize>> = Vec::with_capacity(ids.len());

            for (i, &local) in ids.iter().enumerate() {
                let chosen = select_gossip_targets(local, &ids, k, 0, false, |_| false);
                assert!(
                    chosen.len() <= 30,
                    "trial {trial} node {i} selected too many peers ({}) for 128-node trie overlay",
                    chosen.len()
                );
                adj.push(chosen.into_iter().map(|id| index_of[&id]).collect());
            }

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
                "trial {trial}: dynamic trie overlay partitioned a 128-node mesh"
            );
            let max_hops = dist.into_iter().flatten().max().unwrap_or(0);
            assert!(
                max_hops <= 5,
                "trial {trial}: expected logarithmic diameter <= 5 hops, got {max_hops}"
            );

            // Even with 30% offline nodes, trie fallback keeps remaining 90 online nodes connected.
            let offline: HashSet<EndpointId> = ids.iter().skip(90).copied().collect();
            let online_ids: Vec<EndpointId> = ids.iter().take(90).copied().collect();
            let mut online_adj: Vec<Vec<usize>> = Vec::with_capacity(online_ids.len());
            for &local in &online_ids {
                let chosen =
                    select_gossip_targets(local, &ids, k, 0, false, |id| offline.contains(id));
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
                "trial {trial}: dynamic trie overlay with 30% offline nodes partitioned online nodes"
            );
        }
    }

    #[test]
    fn optimal_bucket_k_scales_with_known_network_size() {
        assert_eq!(optimal_bucket_k(5), 3);
        assert_eq!(optimal_bucket_k(10), 3);
        assert_eq!(optimal_bucket_k(128), 3);
        assert_eq!(optimal_bucket_k(1000), 3);
        assert_eq!(optimal_bucket_k(4096), 4);
        assert_eq!(optimal_bucket_k(100_000), 4);
    }
}
