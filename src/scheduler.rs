// Wakeup bookkeeping for the connection event loop.
//
// The loop used to touch every connection on every iteration: once to find the
// earliest timer, then again to drive quiche, flush tunnels, and reap closed
// connections. A single arriving packet therefore cost O(connections) of work,
// and the 50ms wakeup cap repeated that scan 20 times a second while idle.
//
// This module replaces both halves of the scan:
//
// - `DirtySet` names the connections that actually have work pending, so a
//   round services only those.
// - `TimerQueue` orders connections by their next deadline, so the loop can ask
//   for the earliest one instead of computing a minimum over all of them.

use std::time::Instant;

use crate::fxhash::{FxHashMap, FxHashSet};

/// The connections with work pending for the current round.
///
/// Arrival order is preserved so a connection is serviced in the order its
/// event landed, and membership is deduplicated so several events on one
/// connection still cost a single visit.
///
/// Membership outlives [`take_into`](Self::take_into) so that work discovered
/// partway through a round — the idle sweep closing a tunnel, say — can be
/// appended without servicing a connection twice. [`end_round`](Self::end_round)
/// clears it.
#[derive(Default)]
pub(crate) struct DirtySet {
    pending: Vec<u64>,
    seen: FxHashSet<u64>,
}

impl DirtySet {
    /// Record that `index` needs servicing this round.
    pub(crate) fn mark(&mut self, index: u64) {
        if self.seen.insert(index) {
            self.pending.push(index);
        }
    }

    /// Append everything marked since the last call to `out`.
    ///
    /// Connections already taken this round are not repeated, so this can be
    /// called several times within one round.
    pub(crate) fn take_into(&mut self, out: &mut Vec<u64>) {
        out.append(&mut self.pending);
    }

    /// Forget this round's membership. Both allocations are retained.
    pub(crate) fn end_round(&mut self) {
        self.pending.clear();
        self.seen.clear();
    }
}

/// A deadline-ordered queue of connection wakeups.
///
/// An indexed min-heap keeps exactly one entry per scheduled connection.
/// Replacing and cancelling deadlines cost O(log n); storage is bounded by
/// peak live connections, independent of packet rate or deadline churn.
/// `positions` is a bijection between connection indices and heap positions.
pub(crate) type TimerQueue = DeadlineQueue<Instant>;

pub(crate) struct DeadlineQueue<T> {
    heap: Vec<Timer<T>>,
    positions: FxHashMap<u64, usize>,
}

impl<T> Default for DeadlineQueue<T> {
    fn default() -> Self {
        Self {
            heap: Vec::new(),
            positions: FxHashMap::default(),
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Timer<T> {
    at: T,
    index: u64,
}

impl<T: Copy + Ord> DeadlineQueue<T> {
    /// Insert or replace a connection's deadline without retaining stale entries.
    pub(crate) fn schedule(&mut self, index: u64, at: T) {
        if let Some(&position) = self.positions.get(&index) {
            self.heap[position].at = at;
            self.repair(position);
        } else {
            let position = self.heap.len();
            self.heap.push(Timer { at, index });
            self.positions.insert(index, position);
            self.sift_up(position);
        }
    }

    /// Remove a disarmed or closed connection immediately.
    pub(crate) fn cancel(&mut self, index: u64) {
        let Some(position) = self.positions.remove(&index) else {
            return;
        };
        self.heap.swap_remove(position);
        if position < self.heap.len() {
            *self.positions.get_mut(&self.heap[position].index).unwrap() = position;
            self.repair(position);
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        *self.positions.get_mut(&self.heap[a].index).unwrap() = a;
        *self.positions.get_mut(&self.heap[b].index).unwrap() = b;
    }

    fn sift_up(&mut self, mut position: usize) {
        while position > 0 {
            let parent = (position - 1) / 2;
            if self.heap[parent] <= self.heap[position] {
                break;
            }
            self.swap(parent, position);
            position = parent;
        }
    }

    fn repair(&mut self, mut position: usize) {
        if position > 0 && self.heap[position] < self.heap[(position - 1) / 2] {
            self.sift_up(position);
            return;
        }
        loop {
            let left = 2 * position + 1;
            if left >= self.heap.len() {
                break;
            }
            let right = left + 1;
            let child = if right < self.heap.len() && self.heap[right] < self.heap[left] {
                right
            } else {
                left
            };
            if self.heap[position] <= self.heap[child] {
                break;
            }
            self.swap(position, child);
            position = child;
        }
    }

    /// The earliest live deadline.
    pub(crate) fn next_wakeup(&self) -> Option<(u64, T)> {
        self.heap.first().map(|timer| (timer.index, timer.at))
    }

    /// Pop every entry due at `now`, passing each `(index, deadline)` to
    /// `fire` after removing it from the queue.
    pub(crate) fn expire(&mut self, now: T, mut fire: impl FnMut(u64, T)) {
        while let Some(timer) = self.heap.first() {
            if timer.at > now {
                break;
            }
            let at = timer.at;
            let index = timer.index;
            self.cancel(index);
            fire(index, at);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.heap.len()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn two_deadlines() -> DeadlineQueue<u8> {
        let mut timers = DeadlineQueue {
            heap: vec![Timer { at: 2, index: 0 }, Timer { at: 3, index: 1 }],
            positions: FxHashMap::default(),
        };
        timers.positions.insert(0, 0);
        timers.positions.insert(1, 1);
        timers
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn timer_replace_earlier() {
        let mut timers = two_deadlines();
        timers.schedule(1, 1);
        assert!(timers.next_wakeup() == Some((1, 1)));
        assert!(timers.positions.get(&0) == Some(&1));
        assert!(timers.positions.get(&1) == Some(&0));
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn timer_replace_later() {
        // The root swaps with its only child, then the sift stops at the leaf.
        // Kani still checks that this loop bound is sufficient.
        let mut timers = two_deadlines();
        timers.schedule(0, 4);
        assert!(timers.next_wakeup() == Some((1, 3)));
        assert!(timers.positions.get(&0) == Some(&1));
        assert!(timers.positions.get(&1) == Some(&0));
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn timer_cancel_root() {
        let mut timers = two_deadlines();
        timers.cancel(0);
        assert!(timers.next_wakeup() == Some((1, 3)));
        assert!(timers.positions.get(&0).is_none());
        assert!(timers.positions.get(&1) == Some(&0));
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn timer_expire_due() {
        let mut timers = two_deadlines();
        let now: u8 = kani::any();
        let mut count = 0;
        timers.expire(now, |id, at| {
            assert!((id, at) == (count, 2 + count as u8));
            count += 1;
        });
        assert!(count == u64::from(now >= 2) + u64::from(now >= 3));
        match count {
            0 => {
                assert!(timers.next_wakeup() == Some((0, 2)));
                assert!(timers.positions.get(&0) == Some(&0));
                assert!(timers.positions.get(&1) == Some(&1));
            }
            1 => {
                assert!(timers.next_wakeup() == Some((1, 3)));
                assert!(timers.positions.get(&0).is_none());
                assert!(timers.positions.get(&1) == Some(&0));
            }
            _ => {
                assert!(timers.next_wakeup().is_none());
                assert!(timers.positions.get(&0).is_none());
                assert!(timers.positions.get(&1).is_none());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn dirty_set_preserves_order_and_deduplicates() {
        let mut dirty = DirtySet::default();
        dirty.mark(7);
        dirty.mark(3);
        dirty.mark(7);

        let mut taken = Vec::new();
        dirty.take_into(&mut taken);
        assert_eq!(taken, [7, 3]);
    }

    #[test]
    fn dirty_set_appends_late_marks_without_repeating() {
        let mut dirty = DirtySet::default();
        dirty.mark(1);

        let mut taken = Vec::new();
        dirty.take_into(&mut taken);

        // The idle sweep marking a connection already serviced this round must
        // not queue it a second time, but a new one must still be picked up.
        dirty.mark(1);
        dirty.mark(2);
        dirty.take_into(&mut taken);
        assert_eq!(taken, [1, 2]);
    }

    #[test]
    fn dirty_set_round_boundary_allows_remarking() {
        let mut dirty = DirtySet::default();
        dirty.mark(1);
        let mut taken = Vec::new();
        dirty.take_into(&mut taken);

        dirty.end_round();
        taken.clear();

        dirty.mark(1);
        dirty.take_into(&mut taken);
        assert_eq!(taken, [1]);
    }

    #[test]
    fn end_round_drops_marks_never_taken() {
        let mut dirty = DirtySet::default();
        dirty.mark(4);
        dirty.end_round();

        let mut taken = Vec::new();
        dirty.take_into(&mut taken);
        assert!(taken.is_empty());
    }

    #[test]
    fn timer_queue_reports_earliest_deadline() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();
        assert_eq!(timers.next_wakeup(), None);

        timers.schedule(1, now + Duration::from_millis(50));
        timers.schedule(2, now + Duration::from_millis(10));
        timers.schedule(3, now + Duration::from_millis(30));

        assert_eq!(
            timers.next_wakeup(),
            Some((2, now + Duration::from_millis(10)))
        );
    }

    #[test]
    fn timer_queue_expires_due_entries_in_order() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();
        timers.schedule(1, now + Duration::from_millis(30));
        timers.schedule(2, now + Duration::from_millis(10));
        timers.schedule(3, now + Duration::from_millis(50));

        let mut fired = Vec::new();
        timers.expire(now + Duration::from_millis(30), |index, _| {
            fired.push(index)
        });

        assert_eq!(fired, [2, 1]);
        // The future entry is untouched.
        assert_eq!(timers.len(), 1);
        assert_eq!(
            timers.next_wakeup(),
            Some((3, now + Duration::from_millis(50)))
        );
    }

    #[test]
    fn timer_queue_expires_nothing_before_the_deadline() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();
        timers.schedule(1, now + Duration::from_millis(10));

        let mut fired = Vec::new();
        timers.expire(now, |index, _| fired.push(index));
        assert!(fired.is_empty());
        assert_eq!(timers.len(), 1);
    }

    #[test]
    fn timer_queue_replaces_superseded_entries() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();

        let stale = now + Duration::from_millis(10);
        let live = now + Duration::from_millis(40);
        timers.schedule(1, stale);
        timers.schedule(1, live);

        let mut fired = Vec::new();
        timers.expire(now + Duration::from_millis(40), |index, at| {
            fired.push((index, at));
        });

        assert_eq!(fired, [(1, live)]);
        assert_eq!(timers.len(), 0);
    }

    #[test]
    fn deadline_churn_has_connection_bounded_storage() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();
        for i in 0..100_000 {
            timers.schedule(7, now + Duration::from_micros(i));
        }
        assert_eq!(timers.len(), 1);
        assert_eq!(timers.positions.len(), 1);
        assert!(timers.heap.capacity() <= 4);
        timers.cancel(7);
        assert_eq!(timers.next_wakeup(), None);
        assert!(timers.positions.is_empty());
    }

    #[test]
    fn replacement_cancellation_and_expiry_match_reference() {
        let now = Instant::now();
        let mut timers = TimerQueue::default();
        let mut reference = std::collections::BTreeMap::new();
        let mut random = 17_u64;
        for _ in 0..20_000 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let index = (random >> 32) % 128;
            let at = now + Duration::from_millis((random >> 16) % 1_000);
            match random % 5 {
                0 => {
                    timers.cancel(index);
                    reference.remove(&index);
                }
                1 => {
                    let mut expected: Vec<_> = reference
                        .iter()
                        .filter(|(_, deadline)| **deadline <= at)
                        .map(|(&id, &deadline)| (deadline, id))
                        .collect();
                    expected.sort_unstable();
                    let mut fired = Vec::new();
                    timers.expire(at, |id, deadline| {
                        fired.push((deadline, id));
                        reference.remove(&id);
                    });
                    assert_eq!(fired, expected);
                }
                _ => {
                    timers.schedule(index, at);
                    reference.insert(index, at);
                }
            }
            assert_eq!(timers.len(), reference.len());
            assert_eq!(timers.positions.len(), reference.len());
            let next = reference.iter().map(|(&id, &at)| (at, id)).min();
            assert_eq!(timers.next_wakeup(), next.map(|(at, id)| (id, at)));
            for (position, timer) in timers.heap.iter().enumerate() {
                assert_eq!(timers.positions[&timer.index], position);
            }
        }
    }
}

#[cfg(test)]
mod differential {
    use super::*;
    use std::time::Duration;

    #[test]
    fn indexed_heap_matches_linear_deadline_oracle() {
        // Include replacement, cancellation, re-insertion and equal deadlines.
        let origin = Instant::now();
        for seed in 1..=32 {
            let mut rng = seed;
            let mut deadlines = [None; 16];
            let mut queue = TimerQueue::default();
            for _ in 0..1024 {
                rng = u64::wrapping_add(u64::wrapping_mul(rng, 6364136223846793005), 1);
                let id = ((rng >> 9) % 16) as usize;
                let at = origin + Duration::from_millis((rng >> 32) % 16);
                match rng % 4 {
                    0 => {
                        queue.cancel(id as u64);
                        deadlines[id] = None;
                    }
                    1 => {
                        let mut expected = Vec::new();
                        for (i, deadline) in deadlines.iter_mut().enumerate() {
                            if deadline.is_some_and(|t| t <= at) {
                                expected.push((deadline.take().unwrap(), i as u64));
                            }
                        }
                        expected.sort();
                        let mut actual = Vec::new();
                        queue.expire(at, |i, t| actual.push((t, i)));
                        assert_eq!(actual, expected);
                    }
                    _ => {
                        deadlines[id] = Some(at);
                        queue.schedule(id as u64, at);
                    }
                }
                let next = deadlines
                    .iter()
                    .enumerate()
                    .filter_map(|(i, d)| d.map(|t| (t, i as u64)))
                    .min();
                assert_eq!(queue.next_wakeup(), next.map(|(t, i)| (i, t)));
                assert_eq!(queue.heap.len(), deadlines.iter().flatten().count());
                assert_eq!(queue.heap.len(), queue.positions.len());
                for (i, timer) in queue.heap.iter().enumerate() {
                    assert_eq!(queue.positions.get(&timer.index), Some(&i));
                }
            }
        }
    }

    #[test]
    fn dst_deadline_queue_and_dirty_set_large_scale_64_seeds() {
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

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x8d72_04cb_f5e1_39a6);
            let mut queue = DeadlineQueue::<u32>::default();
            let mut deadlines = std::collections::BTreeMap::<u64, u32>::new();
            let mut dirty = DirtySet::default();
            let mut round_seen = std::collections::BTreeSet::<u64>::new();
            let mut round_pending = std::collections::VecDeque::<u64>::new();
            let mut taken = Vec::new();

            for step in 0usize..500 {
                let id = rng.next_u64() % 128;
                let at = (rng.next_u64() % 64) as u32;
                match rng.next_u64() % 10 {
                    0..=3 => {
                        queue.schedule(id, at);
                        deadlines.insert(id, at);
                    }
                    4 => {
                        queue.cancel(id);
                        deadlines.remove(&id);
                    }
                    5 => {
                        let mut expected: Vec<(u32, u64)> = deadlines
                            .iter()
                            .filter(|(_, d)| **d <= at)
                            .map(|(&k, &d)| (d, k))
                            .collect();
                        expected.sort();
                        for &(_, k) in &expected {
                            deadlines.remove(&k);
                        }
                        let mut actual = Vec::new();
                        queue.expire(at, |k, d| actual.push((d, k)));
                        assert_eq!(actual, expected, "seed={seed} step={step}");
                    }
                    6 | 7 => {
                        dirty.mark(id);
                        if round_seen.insert(id) {
                            round_pending.push_back(id);
                        }
                    }
                    8 => {
                        taken.clear();
                        dirty.take_into(&mut taken);
                        let expected: Vec<u64> = round_pending.drain(..).collect();
                        assert_eq!(taken, expected, "seed={seed} step={step}");
                    }
                    _ => {
                        dirty.end_round();
                        round_seen.clear();
                        round_pending.clear();
                    }
                }

                let next = deadlines.iter().map(|(&k, &d)| (d, k)).min();
                assert_eq!(
                    queue.next_wakeup(),
                    next.map(|(d, k)| (k, d)),
                    "seed={seed} step={step}"
                );
                assert_eq!(queue.heap.len(), deadlines.len(), "seed={seed} step={step}");
                assert_eq!(
                    queue.positions.len(),
                    deadlines.len(),
                    "seed={seed} step={step}"
                );
                for (pos, timer) in queue.heap.iter().enumerate() {
                    assert_eq!(queue.positions.get(&timer.index), Some(&pos));
                    if pos > 0 {
                        let parent = (pos - 1) / 2;
                        let p = &queue.heap[parent];
                        assert!(
                            (p.at, p.index) <= (timer.at, timer.index),
                            "seed={seed} step={step}"
                        );
                    }
                }
            }
        }
    }
}
