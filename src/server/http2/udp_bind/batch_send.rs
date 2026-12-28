//! Pure per-capsule boundary cursor for coalesced HTTP/2 `CONNECT-UDP Bind`
//! sends (`draft-ietf-masque-connect-udp-listen` §3.3).

/// Decision produced when `h2` grants stream flow-control `capacity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BatchSendDecision {
    /// Bytes to emit via `send_data` (`0` means return early without sending).
    pub(crate) send_len: usize,
    /// When `Some(n)`, truncate remaining batch buffer to `n` bytes (dropping
    /// unstarted trailing capsules after close).
    pub(crate) truncate_to: Option<usize>,
    /// When `Some(n)`, invoke `send.reserve_capacity(n)` to reclaim excess
    /// `h2` reservation and prevent `Ordering::Less` stalls.
    pub(crate) release_reservation_to: Option<usize>,
    /// True when the batch stopped at a capsule boundary after close.
    pub(crate) purge_early: bool,
}

/// Tracks capsule boundaries across coalesced bound DATAGRAM frames so
/// close-purge drops unstarted capsules without truncating any started capsule
/// and always reclaims excess `h2` capacity reservations.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BoundDatagramBatchCursor {
    capsule_idx: usize,
    in_capsule_remaining: usize,
    remaining_bytes: usize,
    #[cfg_attr(not(any(kani, test)), allow(dead_code))]
    reserved_capacity: usize,
}

impl BoundDatagramBatchCursor {
    pub(crate) const fn new(total_bytes: usize) -> Self {
        Self {
            capsule_idx: 0,
            in_capsule_remaining: 0,
            remaining_bytes: total_bytes,
            reserved_capacity: 0,
        }
    }

    #[inline]
    #[cfg(any(kani, test))]
    pub(crate) const fn remaining_bytes(&self) -> usize {
        self.remaining_bytes
    }

    #[inline]
    #[cfg(kani)]
    pub(crate) const fn in_capsule_remaining(&self) -> usize {
        self.in_capsule_remaining
    }

    #[inline]
    #[cfg_attr(not(any(kani, test)), allow(dead_code))]
    pub(crate) const fn reserved_capacity(&self) -> usize {
        self.reserved_capacity
    }

    #[inline]
    pub(crate) fn next_reservation(&mut self) -> usize {
        self.reserved_capacity = self.remaining_bytes;
        self.remaining_bytes
    }

    /// Compute the send/truncate/reclaim action once `poll_capacity` yields
    /// `capacity` (> 0) and context liveness is observed as `active`.
    pub(crate) fn on_capacity(
        &mut self,
        capsule_lens: &[usize],
        capacity: usize,
        active: bool,
    ) -> BatchSendDecision {
        let mut truncate_to = None;
        let mut release_reservation_to = None;
        if !active {
            if self.in_capsule_remaining == 0 {
                // At a capsule boundary before byte 0 of the next capsule:
                // drop all remaining capsules and reclaim reservation.
                self.remaining_bytes = 0;
                self.reserved_capacity = 0;
                return BatchSendDecision {
                    send_len: 0,
                    truncate_to: Some(0),
                    release_reservation_to: Some(0),
                    purge_early: true,
                };
            }
            // Mid-capsule: finish only the already-started capsule and drop
            // all trailing coalesced capsules, reclaiming their reservation.
            if self.remaining_bytes > self.in_capsule_remaining {
                self.remaining_bytes = self.in_capsule_remaining;
                self.reserved_capacity = self.in_capsule_remaining;
                truncate_to = Some(self.in_capsule_remaining);
                release_reservation_to = Some(self.in_capsule_remaining);
            }
        }
        let send_len = capacity.min(self.remaining_bytes);
        self.remaining_bytes -= send_len;
        self.reserved_capacity = self.reserved_capacity.saturating_sub(send_len);
        let mut consumed = send_len;
        while consumed > 0 {
            if self.in_capsule_remaining == 0 {
                self.in_capsule_remaining = capsule_lens[self.capsule_idx];
                self.capsule_idx += 1;
            }
            let step = consumed.min(self.in_capsule_remaining);
            self.in_capsule_remaining -= step;
            consumed -= step;
        }
        BatchSendDecision {
            send_len,
            truncate_to,
            release_reservation_to,
            purge_early: false,
        }
    }
}

#[cfg(test)]
mod dst_tests {
    use super::*;

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn next_range(&mut self, lo: usize, hi_inclusive: usize) -> usize {
            lo + (self.next_u64() as usize) % (hi_inclusive - lo + 1)
        }
    }

    #[test]
    fn dst_bound_datagram_batch_close_purge_64_seeds() {
        for seed in 0..64u64 {
            let mut rng = SplitMix64(seed.wrapping_add(0x4242_5544));
            let count = rng.next_range(1, 16);
            let capsule_lens: Vec<usize> = (0..count).map(|_| rng.next_range(1, 2048)).collect();
            let total: usize = capsule_lens.iter().sum();
            let mut boundaries = Vec::with_capacity(count);
            let mut acc = 0usize;
            for &len in &capsule_lens {
                acc += len;
                boundaries.push(acc);
            }

            let close_step = rng.next_range(0, 24);
            let mut cursor = BoundDatagramBatchCursor::new(total);
            let mut active = true;
            let mut sent_total = 0usize;
            let mut close_sent_snapshot: Option<usize> = None;
            let mut step = 0usize;
            let mut purged = false;

            while cursor.remaining_bytes() > 0 {
                let _ = cursor.next_reservation();
                if active && step >= close_step {
                    active = false;
                    close_sent_snapshot = Some(sent_total);
                }
                let cap = match rng.next_range(0, 4) {
                    0 => 1,
                    1 => boundaries
                        .iter()
                        .copied()
                        .find(|&b| b > sent_total)
                        .map_or(1, |b| b - sent_total),
                    2 => rng.next_range(1, 128),
                    3 => rng.next_range(1, 4096),
                    _ => total.saturating_add(16),
                };
                let decision = cursor.on_capacity(&capsule_lens, cap, active);
                if decision.purge_early {
                    assert!(!active);
                    assert_eq!(decision.send_len, 0);
                    assert_eq!(decision.release_reservation_to, Some(0));
                    assert!(sent_total == 0 || boundaries.contains(&sent_total));
                    purged = true;
                    break;
                }
                assert!(decision.send_len <= cap);
                sent_total += decision.send_len;
                step += 1;
            }

            // Never leave excess reserved h2 capacity behind.
            assert_eq!(cursor.reserved_capacity(), 0, "seed={seed}");
            // Every emitted capsule must be complete (zero mid-capsule truncation).
            assert!(
                sent_total == 0 || boundaries.contains(&sent_total),
                "seed={seed}: sent_total={sent_total} not on boundary"
            );
            if let Some(at_close) = close_sent_snapshot {
                let expected = if at_close == 0 {
                    0
                } else {
                    boundaries
                        .iter()
                        .copied()
                        .find(|&b| b >= at_close)
                        .unwrap_or(total)
                };
                assert_eq!(
                    sent_total, expected,
                    "seed={seed}: at_close={at_close}, purged={purged}"
                );
            } else {
                assert_eq!(sent_total, total, "seed={seed}");
            }
        }
    }
}
