//! Pure cross-shard batch permit-carrier logic shared with Loom verification.
//!
//! Contains no Tokio, quiche, or OS dependencies so `verification/rust` can
//! exhaustively explore interleavings over the exact staging, flushing, and
//! partial-drain transitions executed in production.

pub(crate) trait PermitGuard {
    fn merge_permit(&mut self, other: Self);
}

pub(crate) trait SlotPool {
    type Guard: PermitGuard;

    fn try_acquire_slot(&self) -> Option<Self::Guard>;
}

pub(crate) trait BatchSink<T> {
    fn try_send_batch(&self, item: T) -> Result<(), T>;
}

pub(crate) struct ForwardedBatch<T, G> {
    pub(crate) packets: std::vec::IntoIter<T>,
    pub(crate) _slots: G,
}

pub(crate) struct PendingBatch<T, G> {
    pub(crate) packets: Vec<T>,
    pub(crate) slots: Option<G>,
}

impl<T, G> Default for PendingBatch<T, G> {
    fn default() -> Self {
        Self {
            packets: Vec::new(),
            slots: None,
        }
    }
}

/// Reserve one slot for `shard`, build the framed item, and merge the permit
/// into `pending[shard]`. If reservation or framing fails, the permit is
/// released immediately and `on_drop` is called once.
pub(crate) fn stage_packet<P, T>(
    pools: &[P],
    shard: usize,
    pending: &mut [PendingBatch<T, P::Guard>],
    build: impl FnOnce() -> Option<T>,
    on_drop: impl FnOnce(usize, usize),
) where
    P: SlotPool,
{
    let Some(permit) = pools[shard].try_acquire_slot() else {
        on_drop(shard, 1);
        return;
    };
    let Some(item) = build() else {
        drop(permit);
        on_drop(shard, 1);
        return;
    };
    let batch = &mut pending[shard];
    if let Some(slots) = &mut batch.slots {
        slots.merge_permit(permit);
    } else {
        batch.slots = Some(permit);
    }
    batch.packets.push(item);
}

/// Send every non-empty staged batch. Failed sends drop the batch (releasing
/// its carried permits) and report the exact dropped packet count.
pub(crate) fn flush_batches<S, T, G>(
    sinks: &[S],
    pending: &mut [PendingBatch<T, G>],
    mut on_drop: impl FnMut(usize, usize),
) where
    S: BatchSink<ForwardedBatch<T, G>>,
{
    for (shard, batch) in pending.iter_mut().enumerate() {
        if let Some(slots) = batch.slots.take() {
            let packets = std::mem::take(&mut batch.packets).into_iter();
            let count = packets.len();
            if sinks[shard]
                .try_send_batch(ForwardedBatch {
                    packets,
                    _slots: slots,
                })
                .is_err()
            {
                on_drop(shard, count);
            }
        }
    }
}

/// Drain at most `max_packets` across `batch` and subsequent `try_recv()`
/// batches, retaining any unconsumed remainder together with its permit guard.
pub(crate) fn drain_forwarded_batches<T, G>(
    mut batch: ForwardedBatch<T, G>,
    max_packets: usize,
    mut try_recv: impl FnMut() -> Option<ForwardedBatch<T, G>>,
    mut deliver: impl FnMut(T),
) -> Option<ForwardedBatch<T, G>> {
    let mut remaining = max_packets;
    loop {
        let count = remaining.min(batch.packets.len());
        for item in batch.packets.by_ref().take(count) {
            deliver(item);
        }
        remaining -= count;
        if batch.packets.len() != 0 {
            return Some(batch);
        }
        drop(batch);
        if remaining == 0 {
            return None;
        }
        batch = try_recv()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    struct TestGuard {
        count: usize,
        available: Rc<Cell<usize>>,
    }

    impl PermitGuard for TestGuard {
        fn merge_permit(&mut self, mut other: Self) {
            self.count += other.count;
            other.count = 0;
        }
    }

    impl Drop for TestGuard {
        fn drop(&mut self) {
            if self.count > 0 {
                self.available.set(self.available.get() + self.count);
                self.count = 0;
            }
        }
    }

    struct TestPool {
        available: Rc<Cell<usize>>,
    }

    impl SlotPool for TestPool {
        type Guard = TestGuard;

        fn try_acquire_slot(&self) -> Option<Self::Guard> {
            let cur = self.available.get();
            if cur == 0 {
                return None;
            }
            self.available.set(cur - 1);
            Some(TestGuard {
                count: 1,
                available: Rc::clone(&self.available),
            })
        }
    }

    struct TestSink {
        cap: usize,
        queue: std::cell::RefCell<VecDeque<ForwardedBatch<u64, TestGuard>>>,
    }

    impl BatchSink<ForwardedBatch<u64, TestGuard>> for TestSink {
        fn try_send_batch(
            &self,
            item: ForwardedBatch<u64, TestGuard>,
        ) -> Result<(), ForwardedBatch<u64, TestGuard>> {
            let mut q = self.queue.borrow_mut();
            if q.len() >= self.cap {
                Err(item)
            } else {
                q.push_back(item);
                Ok(())
            }
        }
    }

    #[test]
    fn dst_forwarded_batch_permit_conservation_64_seeds() {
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

        const SHARDS: usize = 4;
        const CAP_PER_SHARD: usize = 16;

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0xb52d_0e41_6a79_c8f3);
            let pools: Vec<TestPool> = (0..SHARDS)
                .map(|_| TestPool {
                    available: Rc::new(Cell::new(CAP_PER_SHARD)),
                })
                .collect();
            let sinks: Vec<TestSink> = (0..SHARDS)
                .map(|_| TestSink {
                    cap: 3,
                    queue: std::cell::RefCell::new(VecDeque::new()),
                })
                .collect();
            let mut pending: Vec<PendingBatch<u64, TestGuard>> =
                (0..SHARDS).map(|_| PendingBatch::default()).collect();
            let mut remainders: Vec<Option<ForwardedBatch<u64, TestGuard>>> =
                (0..SHARDS).map(|_| None).collect();
            let mut expected_fifo: Vec<VecDeque<u64>> =
                (0..SHARDS).map(|_| VecDeque::new()).collect();
            let mut next_seq = 1u64;
            let mut dropped_total = [0usize; SHARDS];
            let mut produced_total = [0usize; SHARDS];
            let mut delivered_total = [0usize; SHARDS];

            for step in 0usize..300 {
                let shard = rng.next_u64() as usize % SHARDS;
                match rng.next_u64() % 10 {
                    0..=4 => {
                        let build_ok = (rng.next_u64() % 5) != 1;
                        let seq = next_seq;
                        next_seq += 1;
                        produced_total[shard] += 1;
                        let before_len = pending[shard].packets.len();
                        stage_packet(
                            &pools,
                            shard,
                            &mut pending,
                            || build_ok.then_some(seq),
                            |s, n| dropped_total[s] += n,
                        );
                        if pending[shard].packets.len() > before_len {
                            expected_fifo[shard].push_back(seq);
                        }
                    }
                    5 | 6 => {
                        let snapshot: Vec<usize> =
                            pending.iter().map(|p| p.packets.len()).collect();
                        let sink_full: Vec<bool> = sinks
                            .iter()
                            .map(|s| s.queue.borrow().len() >= s.cap)
                            .collect();
                        flush_batches(&sinks, &mut pending, |s, n| dropped_total[s] += n);
                        for s in 0..SHARDS {
                            if sink_full[s] && snapshot[s] > 0 {
                                // Failed flush drops the last `snapshot[s]` entries pushed for shard `s`.
                                let keep = expected_fifo[s].len() - snapshot[s];
                                expected_fifo[s].truncate(keep);
                            }
                        }
                    }
                    7 | 8 => {
                        let initial = remainders[shard]
                            .take()
                            .or_else(|| sinks[shard].queue.borrow_mut().pop_front());
                        if let Some(batch) = initial {
                            let max_packets = 1 + (rng.next_u64() as usize % 8);
                            let sink = &sinks[shard];
                            let rem = drain_forwarded_batches(
                                batch,
                                max_packets,
                                || sink.queue.borrow_mut().pop_front(),
                                |seq| {
                                    let want = expected_fifo[shard].pop_front().unwrap();
                                    assert_eq!(seq, want, "seed={seed} step={step} shard={shard}");
                                    delivered_total[shard] += 1;
                                },
                            );
                            remainders[shard] = rem;
                        }
                    }
                    _ => {
                        // Simulate shard shutdown dropping remainder and queued sink batches.
                        if let Some(rem) = remainders[shard].take() {
                            dropped_total[shard] += rem.packets.len();
                        }
                        let mut q = sinks[shard].queue.borrow_mut();
                        while let Some(batch) = q.pop_front() {
                            dropped_total[shard] += batch.packets.len();
                        }
                        drop(q);
                        let keep = pending[shard].packets.len();
                        let total = expected_fifo[shard].len();
                        expected_fifo[shard].drain(..total - keep);
                    }
                }

                for s in 0..SHARDS {
                    let staged = pending[s].packets.len();
                    let staged_slots = pending[s].slots.as_ref().map_or(0, |g| g.count);
                    let in_sink: usize = sinks[s]
                        .queue
                        .borrow()
                        .iter()
                        .map(|b| b.packets.len())
                        .sum();
                    let in_sink_slots: usize =
                        sinks[s].queue.borrow().iter().map(|b| b._slots.count).sum();
                    let in_rem = remainders[s].as_ref().map_or(0, |b| b.packets.len());
                    let in_rem_slots = remainders[s].as_ref().map_or(0, |b| b._slots.count);
                    let avail = pools[s].available.get();
                    assert_eq!(staged_slots, staged, "seed={seed} step={step} shard={s}");
                    assert_eq!(
                        avail + staged_slots + in_sink_slots + in_rem_slots,
                        CAP_PER_SHARD,
                        "seed={seed} step={step} shard={s}"
                    );
                    assert_eq!(
                        produced_total[s],
                        delivered_total[s] + dropped_total[s] + staged + in_sink + in_rem,
                        "seed={seed} step={step} shard={s}"
                    );
                }
            }

            pending.clear();
            remainders.clear();
            for s in 0..SHARDS {
                sinks[s].queue.borrow_mut().clear();
                assert_eq!(
                    pools[s].available.get(),
                    CAP_PER_SHARD,
                    "seed={seed} shard={s}"
                );
            }
        }
    }
}
