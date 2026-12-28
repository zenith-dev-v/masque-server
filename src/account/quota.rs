//! Process-wide concurrent tunnel quota enforcement per authenticated account.
//!
//! Counts are keyed by stable account identity rather than reloadable
//! credential objects, so `SIGHUP` reloads never reset active tunnel accounting
//! for unrevoked accounts.

use std::collections::HashMap;
use std::hash::BuildHasher;

use super::rules::{quota_admit_step, quota_release_step};
use crate::AdmissionHash;
use crate::shared_sync::{Arc, Mutex, MutexGuard};

pub(crate) const ACCOUNT_BUCKETS: usize = 16;

/// Stable account identity across listeners, protocols, and `SIGHUP` reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccountKey {
    Basic {
        listener_index: usize,
        username: String,
    },
    SharedBasic {
        account_id: String,
    },
    ClientCert {
        spki: Vec<u8>,
    },
}

#[repr(align(64))]
#[derive(Default)]
struct QuotaBucket(Mutex<HashMap<AccountKey, usize>>);

struct Inner {
    bucket_hash: AdmissionHash,
    counts: [QuotaBucket; ACCOUNT_BUCKETS],
}

impl Inner {
    fn bucket(&self, key: &AccountKey) -> usize {
        self.bucket_hash.hash_one(key) as usize % ACCOUNT_BUCKETS
    }

    fn lock_bucket(&self, index: usize) -> MutexGuard<'_, HashMap<AccountKey, usize>> {
        self.counts[index].0.lock().expect("account quota poisoned")
    }
}

/// Process-wide concurrent tunnel limiter shared by HTTP/2 and HTTP/3.
#[derive(Clone)]
pub(crate) struct AccountTunnelLimiter {
    inner: Arc<Inner>,
}

impl Default for AccountTunnelLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountTunnelLimiter {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                bucket_hash: AdmissionHash::new(),
                counts: std::array::from_fn(|_| QuotaBucket::default()),
            }),
        }
    }

    /// Track an active tunnel for `key`, rejecting if `max_tunnels` is already
    /// reached. Unlimited accounts (`max_tunnels == None`) are still tracked so
    /// a `SIGHUP` reload adding a cap sees existing live tunnels.
    pub(crate) fn try_acquire(
        &self,
        key: AccountKey,
        max_tunnels: Option<usize>,
    ) -> Option<AccountTunnelGuard> {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(&key));
        let current = counts.get(&key).copied().unwrap_or(0);
        let (admitted, next) = quota_admit_step(current, max_tunnels);
        if !admitted {
            return None;
        }
        counts.insert(key.clone(), next);
        Some(AccountTunnelGuard {
            key,
            inner: Arc::clone(&self.inner),
        })
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self, key: &AccountKey) -> usize {
        self.inner
            .lock_bucket(self.inner.bucket(key))
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

/// RAII guard holding one concurrent tunnel slot for an authenticated account.
pub(crate) struct AccountTunnelGuard {
    key: AccountKey,
    inner: Arc<Inner>,
}

impl Drop for AccountTunnelGuard {
    fn drop(&mut self) {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(&self.key));
        let Some(count) = counts.get_mut(&self.key) else {
            debug_assert!(false, "live account tunnel guard has no counter");
            return;
        };
        let next = quota_release_step(*count);
        if next == 0 {
            counts.remove(&self.key);
        } else {
            *count = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dst_account_tunnel_limiter_multi_account_cap_changes_64_seeds() {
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

        let keys = [
            AccountKey::Basic {
                listener_index: 0,
                username: "alice".to_owned(),
            },
            AccountKey::Basic {
                listener_index: 1,
                username: "alice".to_owned(),
            },
            AccountKey::Basic {
                listener_index: 0,
                username: "bob".to_owned(),
            },
            AccountKey::SharedBasic {
                account_id: "shared-1".to_owned(),
            },
            AccountKey::ClientCert {
                spki: vec![1, 2, 3, 4],
            },
            AccountKey::ClientCert {
                spki: vec![5, 6, 7, 8],
            },
        ];
        let cap_choices = [None, Some(0usize), Some(1), Some(2), Some(4)];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0xa812_5f7c_3b94_6de0);
            let limiter = AccountTunnelLimiter::new();
            let mut slots: Vec<Option<(usize, AccountTunnelGuard)>> =
                (0..32).map(|_| None).collect();
            let mut counts = [0usize; 6];
            let mut caps = [None; 6];

            for step in 0usize..350 {
                match rng.next_u64() % 10 {
                    0 => {
                        // Simulate SIGHUP raising/lowering max_tunnels while tunnels stay live.
                        let k = rng.next_u64() as usize % keys.len();
                        caps[k] = cap_choices[rng.next_u64() as usize % cap_choices.len()];
                    }
                    1..=6 => {
                        let slot = rng.next_u64() as usize % slots.len();
                        if slots[slot].is_none() {
                            let k = rng.next_u64() as usize % keys.len();
                            let cap = caps[k];
                            let res = limiter.try_acquire(keys[k].clone(), cap);
                            let expect_ok = cap.is_none_or(|c| counts[k] < c);
                            assert_eq!(res.is_some(), expect_ok, "seed={seed} step={step} k={k}");
                            if let Some(guard) = res {
                                slots[slot] = Some((k, guard));
                                counts[k] += 1;
                            }
                        }
                    }
                    _ => {
                        let slot = rng.next_u64() as usize % slots.len();
                        if let Some((k, guard)) = slots[slot].take() {
                            drop(guard);
                            counts[k] -= 1;
                        }
                    }
                }

                for (k, key) in keys.iter().enumerate() {
                    assert_eq!(
                        limiter.active_count(key),
                        counts[k],
                        "seed={seed} step={step} k={k}"
                    );
                }
            }

            slots.clear();
            for key in &keys {
                assert_eq!(limiter.active_count(key), 0, "seed={seed}");
            }
        }
    }
}
