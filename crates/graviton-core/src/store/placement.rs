//! Which node gets which shard (protocol-shards.md section 6). Pure functions.

use std::collections::HashMap;

use graviton_proto::{ObjectId, PublicKey};

use crate::client::Tier;

#[derive(Debug, Clone, Copy)]
pub struct Candidate {
    pub node: PublicKey,
    pub tier: Tier,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_per_node: usize,
    /// `n - k` as soon as several tiers are in use, so that no tier is required.
    pub max_per_tier: Option<usize>,
}

/// Fill the empty slots of `assigned`, one slot per shard index.
///
/// Nodes are ordered by rendezvous hashing and used in turns. `candidates`
/// contains only nodes that may receive shards now. Slots stay empty if the
/// limits leave no node for them.
pub fn place(
    object: &ObjectId,
    shard_size: u64,
    candidates: &[Candidate],
    limits: Limits,
    assigned: &mut [Option<(PublicKey, Tier)>],
) {
    let mut per_node: HashMap<PublicKey, usize> = HashMap::new();
    let mut per_tier: HashMap<Tier, usize> = HashMap::new();
    for (node, tier) in assigned.iter().flatten() {
        *per_node.entry(*node).or_default() += 1;
        *per_tier.entry(*tier).or_default() += 1;
    }

    let mut order: Vec<(blake3::Hash, &Candidate)> = candidates
        .iter()
        .map(|c| {
            let mut h = blake3::Hasher::new();
            h.update(&object.0).update(&c.node.0);
            (h.finalize(), c)
        })
        .collect();
    order.sort_by(|a, b| b.0.as_bytes().cmp(a.0.as_bytes()));

    let mut placed: HashMap<PublicKey, u64> = HashMap::new();
    for slot in assigned.iter_mut().filter(|s| s.is_none()) {
        // The least used node wins, ties go to the higher score.
        let best = order
            .iter()
            .map(|(_, c)| *c)
            .filter(|c| {
                let used = per_node.get(&c.node).copied().unwrap_or(0);
                let in_tier = per_tier.get(&c.tier).copied().unwrap_or(0);
                let new = placed.get(&c.node).copied().unwrap_or(0);
                used < limits.max_per_node
                    && limits.max_per_tier.is_none_or(|m| in_tier < m)
                    && c.free_bytes >= shard_size.saturating_mul(new + 1)
            })
            .min_by_key(|c| per_node.get(&c.node).copied().unwrap_or(0));
        let Some(c) = best else { continue };
        *slot = Some((c.node, c.tier));
        *per_node.entry(c.node).or_default() += 1;
        *per_tier.entry(c.tier).or_default() += 1;
        *placed.entry(c.node).or_default() += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes(n: u8) -> Vec<Candidate> {
        (0..n)
            .map(|i| Candidate {
                node: PublicKey([i; 32]),
                tier: Tier::Friends,
                free_bytes: u64::MAX,
            })
            .collect()
    }

    const LIMITS: Limits = Limits { max_per_node: 2, max_per_tier: None };

    fn run(obj: u8, c: &[Candidate], limits: Limits, n: usize) -> Vec<Option<(PublicKey, Tier)>> {
        let mut slots = vec![None; n];
        place(&ObjectId([obj; 32]), 100, c, limits, &mut slots);
        slots
    }

    #[test]
    fn two_shards_per_node() {
        for obj in 0..50 {
            let slots = run(obj, &nodes(4), LIMITS, 8);
            for c in nodes(4) {
                assert_eq!(slots.iter().flatten().filter(|s| s.0 == c.node).count(), 2);
            }
        }
    }

    #[test]
    fn partial_when_nodes_are_missing_then_filled_up() {
        let mut slots = run(1, &nodes(3), LIMITS, 8);
        assert_eq!(slots.iter().flatten().count(), 6);
        let before = slots.clone();
        place(&ObjectId([1; 32]), 100, &nodes(4), LIMITS, &mut slots);
        assert_eq!(slots.iter().flatten().count(), 8);
        for (a, b) in before.iter().zip(&slots) {
            assert!(a.is_none() || a == b, "existing shards must not move");
        }
    }

    #[test]
    fn deterministic_and_balanced() {
        let c = nodes(10);
        let mut load = HashMap::new();
        for obj in 0..=255 {
            let a = run(obj, &c, LIMITS, 8);
            assert_eq!(a, run(obj, &c, LIMITS, 8));
            for (node, _) in a.into_iter().flatten() {
                *load.entry(node).or_insert(0u32) += 1;
            }
        }
        // 256 * 8 / 10 is about 205 per node.
        assert!(load.values().all(|l| (150..260).contains(l)), "{load:?}");
    }

    #[test]
    fn respects_tier_limit_and_free_space() {
        let mut c = nodes(8);
        for x in &mut c[4..] {
            x.tier = Tier::Cloud;
        }
        let limits = Limits { max_per_node: 2, max_per_tier: Some(4) };
        let slots = run(3, &c, limits, 8);
        let cloud = slots.iter().flatten().filter(|s| s.1 == Tier::Cloud).count();
        assert_eq!((slots.iter().flatten().count(), cloud), (8, 4));

        let mut c = nodes(4);
        c[0].free_bytes = 150;
        let slots = run(3, &c, LIMITS, 8);
        assert_eq!(slots.iter().flatten().filter(|s| s.0 == c[0].node).count(), 1);
    }
}
