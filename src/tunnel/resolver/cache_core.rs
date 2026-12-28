//! Pure TTL-clamping rules and bounded O(1) LRU expiry table for the async DNS cache.
//!
//! Kept free of external crate dependencies so Kani harnesses in `verification/rust`
//! can import and verify the production cache algorithms directly.

/// Normalize a DNS TTL per RFC 2181 §8: any value with the high bit set is
/// treated as zero rather than masking off the sign bit.
#[inline]
pub(crate) const fn normalize_ttl_secs(raw: u32) -> u32 {
    if (raw & 0x8000_0000) != 0 { 0 } else { raw }
}

/// Parsed HTTP `Age` header value (RFC 9111 §5.1 / RFC 8484 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpAge {
    Seconds(u32),
    Invalid,
}

/// Parse an HTTP `Age` field value strictly as ASCII `delta-seconds` within `u32`.
///
/// Trims optional HTTP whitespace (SP/HTAB). Empty values, signs, internal
/// whitespace, non-digits, and values overflowing `u32` return `HttpAge::Invalid`
/// so callers conservatively skip caching.
pub(crate) fn parse_http_age_value(raw: &str) -> HttpAge {
    let trimmed = raw.trim_matches(|c| c == ' ' || c == '\t');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return HttpAge::Invalid;
    }
    let mut secs: u32 = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return HttpAge::Invalid;
        }
        let digit = u32::from(byte - b'0');
        let Some(next) = secs.checked_mul(10).and_then(|v| v.checked_add(digit)) else {
            return HttpAge::Invalid;
        };
        secs = next;
    }
    HttpAge::Seconds(secs)
}

/// Merge an observed HTTP `Age` header line with any previously seen value.
///
/// Duplicate `Age` headers or non-UTF-8 values fail closed to `HttpAge::Invalid`.
pub(crate) fn merge_http_age_header(
    existing: Option<HttpAge>,
    raw: Option<&str>,
) -> Option<HttpAge> {
    if existing.is_some() {
        return Some(HttpAge::Invalid);
    }
    let Some(value) = raw else {
        return Some(HttpAge::Invalid);
    };
    Some(parse_http_age_value(value))
}

/// Apply an HTTP `Age` header to a DNS wire TTL before local ceiling clamping
/// (RFC 8484 §5.1).
///
/// Invalid `Age` headers or absent TTLs yield `None` (do not cache). High-bit
/// TTLs are normalized to `0` before subtracting `Age`.
#[inline]
pub(crate) const fn apply_http_age_to_ttl(wire_min_ttl: Option<u32>, age: HttpAge) -> Option<u32> {
    match (wire_min_ttl, age) {
        (Some(ttl), HttpAge::Seconds(age_secs)) => {
            Some(normalize_ttl_secs(ttl).saturating_sub(age_secs))
        }
        (None, _) | (_, HttpAge::Invalid) => None,
    }
}

#[inline]
const fn effective_clamped_ttl_secs(wire_min_ttl: Option<u32>, max_ttl_secs: u64) -> Option<u64> {
    if max_ttl_secs == 0 {
        return None;
    }
    match wire_min_ttl {
        None => None,
        Some(raw) => {
            let ttl = normalize_ttl_secs(raw) as u64;
            if ttl == 0 {
                None
            } else if ttl < max_ttl_secs {
                Some(ttl)
            } else {
                Some(max_ttl_secs)
            }
        }
    }
}

/// Compute the effective cache lifetime in seconds for a positive DNS answer.
///
/// Zero, high-bit (RFC 2181 §8), or missing wire TTLs bypass the cache (RFC 1035 §3.2.1).
#[inline]
pub(crate) const fn effective_positive_ttl_secs(
    wire_min_ttl: Option<u32>,
    max_ttl_secs: u64,
) -> Option<u64> {
    effective_clamped_ttl_secs(wire_min_ttl, max_ttl_secs)
}

/// Compute the effective cache lifetime in seconds for a negative DNS answer
/// (`NXDOMAIN` or `NoError` NODATA).
///
/// Per RFC 2308 §2.2/§5, negative entries are cached only when a valid SOA
/// produced a non-zero effective TTL. Missing, invalid, zero, or high-bit TTLs
/// bypass negative caching.
#[inline]
pub(crate) const fn effective_negative_ttl_secs(
    wire_min_ttl: Option<u32>,
    max_negative_ttl_secs: u64,
) -> Option<u64> {
    effective_clamped_ttl_secs(wire_min_ttl, max_negative_ttl_secs)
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

/// Optional borrowed-key lookup extension for [`CacheIndex`] so cache hits can
/// avoid allocating an owned key (such as `String`). Kept separate from
/// [`CacheIndex`] so Kani fixed-array maps remain unchanged.
pub(crate) trait CacheIndexBorrow<K>: CacheIndex<K> {
    fn get_slot_borrowed<Q>(&self, key: &Q) -> Option<usize>
    where
        K: std::borrow::Borrow<Q>,
        Q: ?Sized + Eq + std::hash::Hash;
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

    fn get_slot_idx(&mut self, idx: usize, now: T) -> Option<&V> {
        let expired = self.slots.get(idx).is_some_and(|s| now >= s.expires_at);
        if expired {
            self.remove_index(idx);
            return None;
        }
        self.move_to_front(idx);
        self.slots.get(idx).map(|s| &s.value)
    }

    /// Return the value for `key` if present and unexpired at `now`, promoting it
    /// to MRU. Expired entries are evicted on read.
    #[cfg_attr(not(kani), allow(dead_code))]
    pub(crate) fn get(&mut self, key: &K, now: T) -> Option<&V> {
        let idx = self.index.get_slot(key)?;
        self.get_slot_idx(idx, now)
    }

    /// Borrowed-key variant of [`Self::get`] avoiding owned key allocation on
    /// cache hits and misses.
    pub(crate) fn get_borrowed<Q>(&mut self, key: &Q, now: T) -> Option<&V>
    where
        M: CacheIndexBorrow<K>,
        K: std::borrow::Borrow<Q>,
        Q: ?Sized + Eq + std::hash::Hash,
    {
        let idx = self.index.get_slot_borrowed(key)?;
        self.get_slot_idx(idx, now)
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
