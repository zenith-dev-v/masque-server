//! Pure accumulator for batched HTTP/2 `flow_control().release_capacity()`
//! updates shared across `tcp`, `ip`, and Kani proofs.

/// Accumulates consumed HTTP/2 request body bytes and releases capacity in
/// batches, always flushing before returning `Poll::Pending` or finishing EOF.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FlowReleaseAccumulator {
    unreleased: usize,
    threshold: usize,
    #[cfg(any(kani, test))]
    total_recorded: usize,
    #[cfg(any(kani, test))]
    total_released: usize,
}

impl FlowReleaseAccumulator {
    pub(crate) const fn new(threshold: usize) -> Self {
        Self {
            unreleased: 0,
            threshold,
            #[cfg(any(kani, test))]
            total_recorded: 0,
            #[cfg(any(kani, test))]
            total_released: 0,
        }
    }

    #[inline]
    pub(crate) fn record(&mut self, bytes: usize) {
        self.unreleased = self.unreleased.saturating_add(bytes);
        #[cfg(any(kani, test))]
        {
            self.total_recorded = self.total_recorded.saturating_add(bytes);
        }
    }

    #[inline]
    pub(crate) fn take_all(&mut self) -> Option<usize> {
        if self.unreleased == 0 {
            return None;
        }
        let grant = self.unreleased;
        self.unreleased = 0;
        #[cfg(any(kani, test))]
        {
            self.total_released = self.total_released.saturating_add(grant);
        }
        Some(grant)
    }

    #[inline]
    pub(crate) fn take_after_batch(&mut self, saw_pending: bool, saw_eof: bool) -> Option<usize> {
        if self.unreleased >= self.threshold || saw_pending || saw_eof {
            self.take_all()
        } else {
            None
        }
    }

    #[inline]
    #[cfg_attr(not(any(kani, test)), allow(dead_code))]
    pub(crate) const fn unreleased(&self) -> usize {
        self.unreleased
    }

    #[cfg(any(kani, test))]
    pub(crate) const fn total_recorded(&self) -> usize {
        self.total_recorded
    }

    #[cfg(any(kani, test))]
    pub(crate) const fn total_released(&self) -> usize {
        self.total_released
    }
}

/// Returns the updated last-activity timestamp after a vectored write attempt:
/// any non-zero partial write refreshes the idle deadline immediately rather
/// than waiting for an entire multi-frame batch to drain.
#[inline]
#[cfg_attr(not(any(kani, test)), allow(dead_code))]
pub(crate) const fn partial_write_refreshes_activity(
    written: usize,
    now_ms: u64,
    last_activity_ms: u64,
) -> u64 {
    if written > 0 {
        now_ms
    } else {
        last_activity_ms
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
    }

    #[test]
    fn dst_flow_release_accumulator_conservation_64_seeds() {
        for seed in 0..64u64 {
            let mut rng = SplitMix64(seed.wrapping_add(0xf10c_ba7c));
            let threshold = 1 + (rng.next_u64() as usize % (64 * 1024));
            let mut acc = FlowReleaseAccumulator::new(threshold);
            let mut oracle_released = 0usize;
            let mut oracle_recorded = 0usize;

            for _ in 0..256 {
                match rng.next_u64() % 4 {
                    0 => {
                        let n = rng.next_u64() as usize % (32 * 1024);
                        acc.record(n);
                        oracle_recorded += n;
                    }
                    1 => {
                        if let Some(grant) = acc.take_all() {
                            oracle_released += grant;
                        }
                        assert_eq!(acc.unreleased(), 0, "seed={seed}");
                    }
                    2 => {
                        let saw_pending = (rng.next_u64() & 1) != 0;
                        if let Some(grant) = acc.take_after_batch(saw_pending, false) {
                            oracle_released += grant;
                        }
                        if saw_pending {
                            assert_eq!(acc.unreleased(), 0, "seed={seed}");
                        }
                    }
                    _ => {
                        if let Some(grant) = acc.take_after_batch(false, true) {
                            oracle_released += grant;
                        }
                        assert_eq!(acc.unreleased(), 0, "seed={seed}");
                        assert_eq!(oracle_released, oracle_recorded, "seed={seed}");
                    }
                }
                assert_eq!(acc.total_recorded(), oracle_recorded);
                assert_eq!(acc.total_released(), oracle_released);
                assert_eq!(
                    acc.total_released() + acc.unreleased(),
                    acc.total_recorded()
                );
            }
            if let Some(grant) = acc.take_all() {
                oracle_released += grant;
            }
            assert_eq!(acc.unreleased(), 0);
            assert_eq!(oracle_released, oracle_recorded);
        }
    }

    #[test]
    fn dst_partial_write_progress_refreshes_idle_deadline_64_seeds() {
        for seed in 0..64u64 {
            let mut rng = SplitMix64(seed.wrapping_add(0x1d1e_9a47));
            let idle_timeout_ms = 1_000u64;
            let threshold = 64 * 1024usize;
            let mut acc = FlowReleaseAccumulator::new(threshold);
            let mut now_ms = 0u64;
            let mut last_activity_ms = 0u64;
            let mut oracle_recorded = 0usize;
            let mut oracle_released = 0usize;

            for _ in 0..40 {
                // Inter-write gap stays strictly below idle timeout, yet cumulative
                // duration across one slow batch exceeds 5x idle timeout.
                let gap_ms = 100 + (rng.next_u64() % 400);
                now_ms += gap_ms;
                assert!(
                    now_ms - last_activity_ms < idle_timeout_ms,
                    "seed={seed}: false idle timeout before partial write"
                );
                let written = 1 + (rng.next_u64() as usize % (16 * 1024));
                acc.record(written);
                oracle_recorded += written;
                last_activity_ms =
                    partial_write_refreshes_activity(written, now_ms, last_activity_ms);
                assert_eq!(last_activity_ms, now_ms);
                if let Some(grant) = acc.take_after_batch(false, false) {
                    oracle_released += grant;
                }
                assert_eq!(acc.total_recorded(), oracle_recorded);
                assert_eq!(acc.total_released(), oracle_released);
            }
            assert!(now_ms > 4 * idle_timeout_ms, "seed={seed}");
            // Zero-byte write attempt must never refresh activity.
            assert_eq!(
                partial_write_refreshes_activity(0, now_ms + 50, last_activity_ms),
                last_activity_ms
            );
            if let Some(grant) = acc.take_all() {
                oracle_released += grant;
            }
            assert_eq!(acc.unreleased(), 0);
            assert_eq!(oracle_released, oracle_recorded);
        }
    }
}
