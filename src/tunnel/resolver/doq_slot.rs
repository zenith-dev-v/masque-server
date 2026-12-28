//! Generation-guarded single-slot connection cache for DoQ (RFC 9250).
//!
//! Uses `crate::shared_sync::Mutex` so Loom exhausts the exact production
//! critical sections without holding any lock across `.await`.

use crate::shared_sync::Mutex;

struct SlotInner<H> {
    entry: Option<(u64, H)>,
    next_gen: u64,
}

/// Thread-safe single-slot connection cache with monotonic generation tags.
pub(crate) struct DoqSlotState<H> {
    inner: Mutex<SlotInner<H>>,
}

impl<H: Clone> DoqSlotState<H> {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(SlotInner {
                entry: None,
                next_gen: 1,
            }),
        }
    }

    #[inline]
    pub(crate) fn get(&self) -> Option<(u64, H)> {
        self.inner
            .lock()
            .expect("DoQ slot lock poisoned")
            .entry
            .clone()
    }

    /// Install `candidate` if the slot is empty; otherwise return the existing
    /// entry so concurrent cold dials converge on one connection.
    ///
    /// Returns `(generation, handle, was_cached)`.
    pub(crate) fn install_or_get(&self, candidate: H) -> (u64, H, bool) {
        let mut inner = self.inner.lock().expect("DoQ slot lock poisoned");
        if let Some((generation, existing)) = inner.entry.as_ref() {
            return (*generation, existing.clone(), true);
        }
        let generation = inner.next_gen;
        inner.next_gen = inner.next_gen.wrapping_add(1).max(1);
        inner.entry = Some((generation, candidate.clone()));
        (generation, candidate, false)
    }

    /// Evict the cached entry only if it still matches `used_gen`, preventing a
    /// stale failure from dropping a fresher connection installed by another task.
    pub(crate) fn evict_if_generation(&self, used_gen: u64) -> bool {
        let mut inner = self.inner.lock().expect("DoQ slot lock poisoned");
        if inner
            .entry
            .as_ref()
            .is_some_and(|(generation, _)| *generation == used_gen)
        {
            inner.entry = None;
            return true;
        }
        false
    }

    /// Only retry once when a previously cached connection failed with a
    /// transport error (never retry fresh cold dials or DNS-level `InvalidData`).
    #[inline]
    pub(crate) const fn should_retry(was_cached: bool, is_invalid_data: bool) -> bool {
        was_cached && !is_invalid_data
    }
}
