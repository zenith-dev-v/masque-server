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
