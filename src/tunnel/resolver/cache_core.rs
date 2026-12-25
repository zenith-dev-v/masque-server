//! Pure TTL-clamping rules and bounded O(1) LRU expiry table for the async DNS cache.
//!
//! Kept free of external crate dependencies so Kani harnesses in `verification/rust`
//! can import and verify the production cache algorithms directly.

/// Compute the effective cache lifetime in seconds for a positive DNS answer.
///
/// Zero or missing wire TTLs bypass the cache (RFC 1035 §3.2.1).
#[inline]
pub(crate) const fn effective_positive_ttl_secs(
    wire_min_ttl: Option<u32>,
    max_ttl_secs: u64,
) -> Option<u64> {
    if max_ttl_secs == 0 {
        return None;
    }
    match wire_min_ttl {
        Some(0) | None => None,
        Some(ttl) => {
            let ttl = ttl as u64;
            if ttl < max_ttl_secs {
                Some(ttl)
            } else {
                Some(max_ttl_secs)
            }
        }
    }
}

/// Compute the effective cache lifetime in seconds for a negative DNS answer
/// (`NXDOMAIN` or `NoError` NODATA).
///
/// An explicit zero SOA negative TTL bypasses negative caching. When no SOA
/// record is present, `max_negative_ttl_secs` bounds the negative entry.
#[inline]
pub(crate) const fn effective_negative_ttl_secs(
    wire_min_ttl: Option<u32>,
    max_negative_ttl_secs: u64,
) -> Option<u64> {
    if max_negative_ttl_secs == 0 {
        return None;
    }
    match wire_min_ttl {
        Some(0) => None,
        Some(ttl) => {
            let ttl = ttl as u64;
            if ttl < max_negative_ttl_secs {
                Some(ttl)
            } else {
                Some(max_negative_ttl_secs)
            }
        }
        None => Some(max_negative_ttl_secs),
    }
}

/// Key-to-slot index abstraction allowing `FxHashMap` in production and a small
/// fixed-array map under Kani without duplicating `LruTable`.
pub(crate) trait CacheIndex<K> {
    fn get_slot(&self, key: &K) -> Option<usize>;
    fn insert_slot(&mut self, key: K, slot: usize) -> Option<usize>;
    fn remove_slot(&mut self, key: &K) -> Option<usize>;
    #[cfg(kani)]
    fn len_slots(&self) -> usize;
}

/// Slot arena storage abstraction allowing `Vec` in production and fixed
/// stack storage under Kani without duplicating `LruTable`.
pub(crate) trait SlotStore<T> {
    #[cfg(kani)]
    fn len(&self) -> usize;
    fn get(&self, idx: usize) -> Option<&T>;
    fn get_mut(&mut self, idx: usize) -> Option<&mut T>;
    fn set(&mut self, idx: usize, value: Option<T>);
    fn take(&mut self, idx: usize) -> Option<T>;
    fn push_empty(&mut self) -> usize;
}

impl<T> SlotStore<T> for Vec<Option<T>> {
    #[cfg(kani)]
    fn len(&self) -> usize {
        Vec::len(self)
    }

    fn get(&self, idx: usize) -> Option<&T> {
        self[idx].as_ref()
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        self[idx].as_mut()
    }

    fn set(&mut self, idx: usize, value: Option<T>) {
        self[idx] = value;
    }

    fn take(&mut self, idx: usize) -> Option<T> {
        self[idx].take()
    }

    fn push_empty(&mut self) -> usize {
        let idx = self.len();
        self.push(None);
        idx
    }
}

/// Free-slot stack abstraction allowing `Vec<usize>` in production and fixed
/// stack storage under Kani without duplicating `LruTable`.
pub(crate) trait FreeList {
    fn push_free(&mut self, idx: usize);
    fn pop_free(&mut self) -> Option<usize>;
    #[cfg(kani)]
    fn len_free(&self) -> usize;
}

impl FreeList for Vec<usize> {
    fn push_free(&mut self, idx: usize) {
        self.push(idx);
    }

    fn pop_free(&mut self) -> Option<usize> {
        self.pop()
    }

    #[cfg(kani)]
    fn len_free(&self) -> usize {
        self.len()
    }
}

pub(crate) struct LruSlot<K, V, T> {
    key: K,
    value: V,
    expires_at: T,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded doubly-linked LRU table backed by a reusable slot arena.
///
/// `head` holds the most recently used entry and `tail` holds the eviction
/// candidate. `slots.len()` and `len` never exceed `max_entries`.
pub(crate) struct LruTable<K, V, T, M, S = Vec<Option<LruSlot<K, V, T>>>, F = Vec<usize>> {
    max_entries: usize,
    slots: S,
    free: F,
    index: M,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
    _marker: std::marker::PhantomData<(K, V, T)>,
}

impl<K, V, T, M> LruTable<K, V, T, M>
where
    K: Clone + Eq,
    T: Copy + Ord,
    M: CacheIndex<K>,
{
    #[cfg_attr(kani, allow(dead_code))]
    pub(crate) fn new(max_entries: usize, index: M) -> Self {
        let initial_cap = max_entries.min(64);
        Self::with_storage(
            max_entries,
            index,
            Vec::with_capacity(initial_cap),
            Vec::with_capacity(initial_cap),
        )
    }
}

impl<K, V, T, M, S, F> LruTable<K, V, T, M, S, F>
where
    K: Clone + Eq,
    T: Copy + Ord,
    M: CacheIndex<K>,
    S: SlotStore<LruSlot<K, V, T>>,
    F: FreeList,
{
    pub(crate) fn with_storage(max_entries: usize, index: M, slots: S, free: F) -> Self {
        Self {
            max_entries,
            slots,
            free,
            index,
            head: None,
            tail: None,
            len: 0,
            _marker: std::marker::PhantomData,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[cfg(kani)]
    pub(crate) fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Return the value for `key` if present and unexpired at `now`, promoting it
    /// to MRU. Expired entries are evicted on read.
    pub(crate) fn get(&mut self, key: &K, now: T) -> Option<&V> {
        let idx = self.index.get_slot(key)?;
        let expired = self.slots.get(idx).is_some_and(|s| now >= s.expires_at);
        if expired {
            self.remove_index(idx);
            return None;
        }
        self.move_to_front(idx);
        self.slots.get(idx).map(|s| &s.value)
    }

    /// Remove `key` if present, returning whether an entry was evicted.
    pub(crate) fn remove(&mut self, key: &K) -> bool {
        let Some(idx) = self.index.get_slot(key) else {
            return false;
        };
        self.remove_index(idx);
        true
    }

    /// Insert or update `(key, value)` expiring at `expires_at`.
    ///
    /// Entries with `max_entries == 0` or `expires_at <= now` are never stored;
    /// if `key` already exists in that case, it is removed.
    pub(crate) fn insert(&mut self, key: K, value: V, expires_at: T, now: T) {
        if self.max_entries == 0 || expires_at <= now {
            if let Some(existing) = self.index.get_slot(&key) {
                self.remove_index(existing);
            }
            return;
        }

        if let Some(idx) = self.index.get_slot(&key) {
            if let Some(slot) = self.slots.get_mut(idx) {
                slot.value = value;
                slot.expires_at = expires_at;
            }
            self.move_to_front(idx);
            return;
        }

        let idx = if self.len == self.max_entries {
            let victim = self.tail.expect("full non-empty LRU must have a tail");
            self.unlink(victim);
            if let Some(old) = self.slots.take(victim) {
                let removed = self.index.remove_slot(&old.key);
                debug_assert_eq!(removed, Some(victim));
            }
            self.len -= 1;
            victim
        } else if let Some(reused) = self.free.pop_free() {
            reused
        } else {
            self.slots.push_empty()
        };

        let old_mapping = self.index.insert_slot(key.clone(), idx);
        debug_assert!(old_mapping.is_none());
        self.slots.set(
            idx,
            Some(LruSlot {
                key,
                value,
                expires_at,
                prev: None,
                next: None,
            }),
        );
        self.push_front(idx);
        self.len += 1;
    }

    fn remove_index(&mut self, idx: usize) {
        self.unlink(idx);
        if let Some(slot) = self.slots.take(idx) {
            let removed = self.index.remove_slot(&slot.key);
            debug_assert_eq!(removed, Some(idx));
        }
        self.free.push_free(idx);
        self.len -= 1;
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.slots.get(idx) {
            Some(slot) => (slot.prev, slot.next),
            None => return,
        };
        if let Some(prev_idx) = prev {
            if let Some(prev_slot) = self.slots.get_mut(prev_idx) {
                prev_slot.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(next_idx) = next {
            if let Some(next_slot) = self.slots.get_mut(next_idx) {
                next_slot.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(slot) = self.slots.get_mut(idx) {
            slot.prev = None;
            slot.next = None;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(slot) = self.slots.get_mut(idx) {
            slot.prev = None;
            slot.next = old_head;
        }
        if let Some(head_idx) = old_head {
            if let Some(head_slot) = self.slots.get_mut(head_idx) {
                head_slot.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    /// Assert structural invariants of the arena, doubly-linked list, and index map.
    #[cfg(kani)]
    pub(crate) fn check_invariants(&self) {
        assert!(self.slots.len() <= self.max_entries);
        assert!(self.len <= self.max_entries);
        assert!(self.index.len_slots() == self.len);
        assert!(self.len + self.free.len_free() == self.slots.len());

        let mut walked = 0usize;
        let mut prev = None;
        let mut cur = self.head;
        while let Some(idx) = cur {
            assert!(idx < self.slots.len());
            assert!(walked < self.slots.len());
            let Some(slot) = self.slots.get(idx) else {
                panic!();
            };
            assert!(slot.prev == prev);
            assert!(self.index.get_slot(&slot.key) == Some(idx));
            prev = Some(idx);
            cur = slot.next;
            walked += 1;
        }
        assert!(walked == self.len);
        assert!(prev == self.tail);
        if self.len == 0 {
            assert!(self.head.is_none());
            assert!(self.tail.is_none());
        }
    }
}

/// Family preference order shared between the resolver fast path and Kani proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheFamilyOrder {
    Ipv6First,
    Ipv4First,
    Ipv4Only,
    Ipv6Only,
}

/// Lookup state for a single DNS address family in the shared cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachedFamilyState {
    Miss,
    Negative,
    Positive,
}

/// Result of evaluating the dual-stack cache fast path for one candidate name.
///
/// Any consulted `Miss` fails closed to `CacheMiss` so the caller never bypasses
/// a missing sibling query (which could hide an incomplete snapshot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CachedDualStackDecision {
    CacheMiss,
    AuthoritativeEmpty,
    V4Only,
    V6Only,
    V4ThenV6,
    V6ThenV4,
}

/// Decide whether a single candidate name can be served purely from cached entries.
#[inline]
pub(crate) const fn resolve_cached_dual_stack(
    order: CacheFamilyOrder,
    v4: CachedFamilyState,
    v6: CachedFamilyState,
) -> CachedDualStackDecision {
    match order {
        CacheFamilyOrder::Ipv4Only => match v4 {
            CachedFamilyState::Miss => CachedDualStackDecision::CacheMiss,
            CachedFamilyState::Negative => CachedDualStackDecision::AuthoritativeEmpty,
            CachedFamilyState::Positive => CachedDualStackDecision::V4Only,
        },
        CacheFamilyOrder::Ipv6Only => match v6 {
            CachedFamilyState::Miss => CachedDualStackDecision::CacheMiss,
            CachedFamilyState::Negative => CachedDualStackDecision::AuthoritativeEmpty,
            CachedFamilyState::Positive => CachedDualStackDecision::V6Only,
        },
        CacheFamilyOrder::Ipv4First => match (v4, v6) {
            (CachedFamilyState::Miss, _) | (_, CachedFamilyState::Miss) => {
                CachedDualStackDecision::CacheMiss
            }
            (CachedFamilyState::Negative, CachedFamilyState::Negative) => {
                CachedDualStackDecision::AuthoritativeEmpty
            }
            (CachedFamilyState::Positive, CachedFamilyState::Negative) => {
                CachedDualStackDecision::V4Only
            }
            (CachedFamilyState::Negative, CachedFamilyState::Positive) => {
                CachedDualStackDecision::V6Only
            }
            (CachedFamilyState::Positive, CachedFamilyState::Positive) => {
                CachedDualStackDecision::V4ThenV6
            }
        },
        CacheFamilyOrder::Ipv6First => match (v6, v4) {
            (CachedFamilyState::Miss, _) | (_, CachedFamilyState::Miss) => {
                CachedDualStackDecision::CacheMiss
            }
            (CachedFamilyState::Negative, CachedFamilyState::Negative) => {
                CachedDualStackDecision::AuthoritativeEmpty
            }
            (CachedFamilyState::Positive, CachedFamilyState::Negative) => {
                CachedDualStackDecision::V6Only
            }
            (CachedFamilyState::Negative, CachedFamilyState::Positive) => {
                CachedDualStackDecision::V4Only
            }
            (CachedFamilyState::Positive, CachedFamilyState::Positive) => {
                CachedDualStackDecision::V6ThenV4
            }
        },
    }
}
