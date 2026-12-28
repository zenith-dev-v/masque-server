//! Process-wide source admission for transport connections.
//!
//! One source may legitimately use several HTTP/2 and HTTP/3 connections, but
//! it must not be able to consume the entire process-wide connection budget.
//! The table is bounded by live admissions: every key owns at least one guard,
//! and every guard is released when its connection task or QUIC state drops.

use crate::AdmissionHash;
use crate::shared_sync::{Arc, Mutex, MutexGuard};
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;

pub(crate) const SOURCE_BUCKETS: usize = 16;

#[repr(align(64))]
#[derive(Default)]
struct SourceBucket(Mutex<HashMap<IpAddr, usize>>);

struct Inner {
    max_per_ip: usize,
    // Source addresses are peer-controlled; use randomized hashing for
    // both the bucket selection and the maps inside the buckets.
    bucket_hash: AdmissionHash,
    counts: [SourceBucket; SOURCE_BUCKETS],
}

impl Inner {
    fn bucket(&self, source: IpAddr) -> usize {
        self.bucket_hash.hash_one(source) as usize % SOURCE_BUCKETS
    }

    fn lock_bucket(&self, index: usize) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
        self.counts[index]
            .0
            .lock()
            .expect("source admissions poisoned")
    }

    fn increment(&self, counts: &mut HashMap<IpAddr, usize>, source: IpAddr) -> bool {
        let count = counts.entry(source).or_default();
        if *count >= self.max_per_ip {
            return false;
        }
        *count += 1;
        true
    }
}

#[derive(Clone)]
pub(crate) struct SourceAdmissionLimiter {
    inner: Arc<Inner>,
}

impl SourceAdmissionLimiter {
    pub(crate) fn new(max_per_ip: usize) -> Self {
        debug_assert!(max_per_ip > 0);
        Self {
            inner: Arc::new(Inner {
                max_per_ip,
                bucket_hash: AdmissionHash::new(),
                counts: std::array::from_fn(|_| SourceBucket::default()),
            }),
        }
    }

    pub(crate) fn try_acquire(&self, source: IpAddr) -> Option<SourceAdmission> {
        let source = source.to_canonical();
        let mut counts = self.inner.lock_bucket(self.inner.bucket(source));
        if !self.inner.increment(&mut counts, source) {
            return None;
        }
        Some(SourceAdmission {
            source,
            inner: Arc::clone(&self.inner),
        })
    }
}

pub(crate) struct SourceAdmission {
    source: IpAddr,
    inner: Arc<Inner>,
}

impl SourceAdmission {
    pub(crate) fn source(&self) -> IpAddr {
        self.source
    }

    /// Move a live admission to a newly validated source address.
    ///
    /// QUIC can keep one transport connection alive while its peer address
    /// changes. Updating both counters while holding their locks prevents a
    /// migration from temporarily escaping the per-source bound, and leaves
    /// the original admission untouched when the destination source is full.
    pub(crate) fn try_rebind(&mut self, source: IpAddr) -> bool {
        let source = source.to_canonical();
        if source == self.source {
            return true;
        }

        let previous = self.inner.bucket(self.source);
        let next = self.inner.bucket(source);
        let mut first = self.inner.lock_bucket(previous.min(next));
        if previous == next {
            if !self.inner.increment(&mut first, source) {
                return false;
            }
            decrement(&mut first, self.source);
        } else {
            // Opposite migrations must acquire both locks in the same order.
            let mut second = self.inner.lock_bucket(previous.max(next));
            let (old, new) = if previous < next {
                (&mut first, &mut second)
            } else {
                (&mut second, &mut first)
            };
            if !self.inner.increment(new, source) {
                return false;
            }
            decrement(old, self.source);
        }
        self.source = source;
        true
    }
}

impl Drop for SourceAdmission {
    fn drop(&mut self) {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(self.source));
        decrement(&mut counts, self.source);
    }
}

fn decrement(counts: &mut HashMap<IpAddr, usize>, source: IpAddr) {
    let Some(count) = counts.get_mut(&source) else {
        debug_assert!(false, "live source admission has no counter");
        return;
    };
    *count -= 1;
    if *count == 0 {
        counts.remove(&source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_connection_migrations_match_capacity_oracle() {
        use std::collections::{HashSet, VecDeque};
        use std::net::Ipv4Addr;

        let sources = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ];
        let initial: [Option<usize>; 2] = [None; 2];
        let mut seen = HashSet::from([initial]);
        let mut pending = VecDeque::from([initial]);
        while let Some(state) = pending.pop_front() {
            for slot in 0..2 {
                for destination in [None, Some(0), Some(1)] {
                    // Rebuild the node before exploring each outgoing edge.
                    let limiter = SourceAdmissionLimiter::new(1);
                    let mut actual =
                        state.map(|key| key.map(|i| limiter.try_acquire(sources[i]).unwrap()));
                    let mut next = state;
                    if destination.is_none() || destination != state[1 - slot] {
                        next[slot] = destination;
                    }
                    match destination {
                        None => {
                            actual[slot].take();
                        }
                        Some(i) => match &mut actual[slot] {
                            Some(guard) => {
                                assert_eq!(guard.try_rebind(sources[i]), next[slot] == destination);
                            }
                            empty => *empty = limiter.try_acquire(sources[i]),
                        },
                    }
                    for (guard, expected) in actual.iter().zip(next) {
                        assert_eq!(
                            guard.as_ref().map(SourceAdmission::source),
                            expected.map(|i| sources[i])
                        );
                    }
                    for (i, ip) in sources.iter().enumerate() {
                        assert_eq!(limiter.try_acquire(*ip).is_some(), !next.contains(&Some(i)));
                    }
                    if seen.insert(next) {
                        pending.push_back(next);
                    }
                }
            }
        }
        assert_eq!(seen.len(), 7);
    }

    #[test]
    fn one_source_is_bounded_and_release_restores_capacity() {
        let limiter = SourceAdmissionLimiter::new(2);
        let first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let second = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_none());

        drop(first);
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_some());
        drop(second);
    }

    #[test]
    fn independent_sources_do_not_share_a_limit() {
        let limiter = SourceAdmissionLimiter::new(1);
        let _first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let _second = limiter.try_acquire("192.0.2.2".parse().unwrap()).unwrap();
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_the_ipv4_counter() {
        let limiter = SourceAdmissionLimiter::new(1);
        let _first = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let mapped = "::ffff:192.0.2.1".parse::<IpAddr>().unwrap();
        assert!(limiter.try_acquire(mapped).is_none());
    }

    #[test]
    fn live_admission_rebinds_atomically() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();

        assert!(admission.try_rebind("192.0.2.2".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.2".parse::<IpAddr>().unwrap());
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_some());
        assert!(limiter.try_acquire("192.0.2.2".parse().unwrap()).is_none());
    }

    #[test]
    fn rejected_rebind_keeps_the_original_admission() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();
        let _occupied = limiter.try_acquire("192.0.2.2".parse().unwrap()).unwrap();

        assert!(!admission.try_rebind("192.0.2.2".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.1".parse::<IpAddr>().unwrap());
        assert!(limiter.try_acquire("192.0.2.1".parse().unwrap()).is_none());
    }

    #[test]
    fn rebind_canonicalizes_ipv4_mapped_ipv6() {
        let limiter = SourceAdmissionLimiter::new(1);
        let mut admission = limiter.try_acquire("192.0.2.1".parse().unwrap()).unwrap();

        assert!(admission.try_rebind("::ffff:192.0.2.1".parse().unwrap()));
        assert_eq!(admission.source(), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn dst_source_admission_multi_source_rebind_and_drop_64_seeds() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
        }

        let caps = [1usize, 2, 3, 5];
        let sources: [IpAddr; 8] = [
            "192.0.2.1".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            "::ffff:192.0.2.2".parse().unwrap(),
            "192.0.2.3".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
        ];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x73c9_2b15_e480_a6fd);
            let max_per_ip = caps[rng.next_u64() as usize % caps.len()];
            let limiter = SourceAdmissionLimiter::new(max_per_ip);
            let mut slots: Vec<Option<SourceAdmission>> = (0..24).map(|_| None).collect();
            let mut counts: std::collections::BTreeMap<IpAddr, usize> =
                std::collections::BTreeMap::new();

            for step in 0usize..350 {
                let slot = rng.next_u64() as usize % slots.len();
                let raw = sources[rng.next_u64() as usize % sources.len()];
                let canon = raw.to_canonical();

                match rng.next_u64() % 4 {
                    0 | 1 => {
                        if slots[slot].is_none() {
                            let cur = counts.get(&canon).copied().unwrap_or(0);
                            let res = limiter.try_acquire(raw);
                            assert_eq!(res.is_some(), cur < max_per_ip, "seed={seed} step={step}");
                            if let Some(adm) = res {
                                assert_eq!(adm.source(), canon);
                                slots[slot] = Some(adm);
                                *counts.entry(canon).or_insert(0) += 1;
                            }
                        }
                    }
                    2 => {
                        if let Some(adm) = slots[slot].as_mut() {
                            let old = adm.source();
                            let ok = adm.try_rebind(raw);
                            if canon == old {
                                assert!(ok, "seed={seed} step={step}");
                                assert_eq!(adm.source(), old);
                            } else {
                                let dst_cur = counts.get(&canon).copied().unwrap_or(0);
                                assert_eq!(ok, dst_cur < max_per_ip, "seed={seed} step={step}");
                                if ok {
                                    assert_eq!(adm.source(), canon);
                                    let old_c = counts.get_mut(&old).unwrap();
                                    *old_c -= 1;
                                    if *old_c == 0 {
                                        counts.remove(&old);
                                    }
                                    *counts.entry(canon).or_insert(0) += 1;
                                } else {
                                    assert_eq!(adm.source(), old);
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(adm) = slots[slot].take() {
                            let old = adm.source();
                            drop(adm);
                            let old_c = counts.get_mut(&old).unwrap();
                            *old_c -= 1;
                            if *old_c == 0 {
                                counts.remove(&old);
                            }
                        }
                    }
                }

                for &c in counts.values() {
                    assert!(c <= max_per_ip, "seed={seed} step={step}");
                }
                let mut observed: std::collections::BTreeMap<IpAddr, usize> =
                    std::collections::BTreeMap::new();
                for adm in slots.iter().flatten() {
                    *observed.entry(adm.source()).or_insert(0) += 1;
                }
                assert_eq!(observed, counts, "seed={seed} step={step}");
            }

            slots.clear();
            let canonical_sources: [IpAddr; 6] = [
                "192.0.2.1".parse().unwrap(),
                "192.0.2.2".parse().unwrap(),
                "192.0.2.3".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
                "2001:db8::3".parse().unwrap(),
            ];
            for ip in canonical_sources {
                let mut held = Vec::with_capacity(max_per_ip);
                for _ in 0..max_per_ip {
                    held.push(limiter.try_acquire(ip).expect("full capacity restored"));
                }
                assert!(limiter.try_acquire(ip).is_none());
            }
        }
    }
}
