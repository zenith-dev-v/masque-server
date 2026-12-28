//! Atomic cache-plus-in-flight coalescing state machine.
//!
//! Uses `crate::shared_sync` so Loom verifies the exact production critical
//! sections and RAII guard lifecycle without duplicating synchronization logic.

use std::borrow::Borrow;
use std::hash::Hash;

use super::cache_core::{CacheIndex, CacheIndexBorrow, LruTable};
use crate::fxhash::FxHashMap;
use crate::shared_sync::{Arc, Mutex};

impl<K: Eq + Hash> CacheIndex<K> for FxHashMap<K, usize> {
    fn get_slot(&self, key: &K) -> Option<usize> {
        self.get(key).copied()
    }

    fn insert_slot(&mut self, key: K, slot: usize) -> Option<usize> {
        self.insert(key, slot)
    }

    fn remove_slot(&mut self, key: &K) -> Option<usize> {
        self.remove(key)
    }

    #[cfg(kani)]
    fn len_slots(&self) -> usize {
        self.len()
    }
}

impl<K: Eq + Hash> CacheIndexBorrow<K> for FxHashMap<K, usize> {
    fn get_slot_borrowed<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        self.get(key).copied()
    }
}

/// Outcome value published when a leader guard drops before calling `complete`.
pub(crate) trait CancelOutcome {
    fn cancelled() -> Self;
}

/// Broadcast channel abstraction backed by `tokio::sync::watch` in production
/// and a Loom `Mutex` + `Condvar` cell under concurrency model checking.
pub(crate) trait FlightSignal<O>: Sized {
    type Waiter;

    fn new_flight() -> Self;
    fn subscribe(flight: &Arc<Self>) -> Self::Waiter;
    fn publish(&self, outcome: O);
}

/// Atomic cache update applied by `LeaderGuard::complete` alongside removing
/// the in-flight registration.
pub(crate) enum CacheWrite<V, T> {
    LeaveUnchanged,
    Invalidate,
    Store { value: V, expires_at: T },
}

/// Atomic outcome of checking the cache and joining/acquiring an in-flight slot.
pub(crate) enum LookupDecision<V, L, W> {
    Hit(V),
    Leader(L),
    Follower(W),
}

struct CoalesceState<K, V, T, F> {
    table: LruTable<K, V, T, FxHashMap<K, usize>>,
    in_flight: FxHashMap<K, Arc<F>>,
}

/// Single-lock bounded LRU cache paired with bounded in-flight coalescing.
///
/// Unifying `table` and `in_flight` under one mutex eliminates the TOCTOU gap
/// between checking for a cache hit and registering/joining an in-flight lookup.
pub(crate) struct CoalesceCache<K, V, T, O, F> {
    state: Mutex<CoalesceState<K, V, T, F>>,
    max_in_flight: usize,
    _outcome: std::marker::PhantomData<O>,
}

/// RAII ownership of one in-flight leader attempt.
///
/// Dropping without calling `complete` removes only this guard's own entry
/// (checked via `Arc::ptr_eq`) and wakes all followers with `O::cancelled()`.
pub(crate) struct LeaderGuard<K, V, T, O, F>
where
    K: Clone + Eq + Hash,
    T: Copy + Ord,
    O: CancelOutcome,
    F: FlightSignal<O>,
{
    cache: Arc<CoalesceCache<K, V, T, O, F>>,
    key: K,
    flight: Arc<F>,
    registered: bool,
    finished: bool,
}

impl<K, V, T, O, F> LeaderGuard<K, V, T, O, F>
where
    K: Clone + Eq + Hash,
    T: Copy + Ord,
    O: CancelOutcome,
    F: FlightSignal<O>,
{
    pub(crate) fn complete(mut self, outcome: O, write: CacheWrite<V, T>, now: T) {
        self.finished = true;
        {
            let mut state = self.cache.state.lock().expect("DNS cache poisoned");
            match write {
                CacheWrite::LeaveUnchanged => {}
                CacheWrite::Invalidate => {
                    state.table.remove(&self.key);
                }
                CacheWrite::Store { value, expires_at } => {
                    state.table.insert(self.key.clone(), value, expires_at, now);
                }
            }
            if self.registered
                && state
                    .in_flight
                    .get(&self.key)
                    .is_some_and(|entry| Arc::ptr_eq(entry, &self.flight))
            {
                state.in_flight.remove(&self.key);
            }
        }
        // Publish after dropping the mutex so woken waiters never contend on it.
        self.flight.publish(outcome);
    }
}

impl<K, V, T, O, F> Drop for LeaderGuard<K, V, T, O, F>
where
    K: Clone + Eq + Hash,
    T: Copy + Ord,
    O: CancelOutcome,
    F: FlightSignal<O>,
{
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if self.registered {
            let mut state = self.cache.state.lock().expect("DNS cache poisoned");
            if state
                .in_flight
                .get(&self.key)
                .is_some_and(|entry| Arc::ptr_eq(entry, &self.flight))
            {
                state.in_flight.remove(&self.key);
            }
        }
        self.flight.publish(O::cancelled());
    }
}

impl<K, V, T, O, F> CoalesceCache<K, V, T, O, F>
where
    K: Clone + Eq + Hash,
    V: Clone,
    T: Copy + Ord,
    O: CancelOutcome,
    F: FlightSignal<O>,
{
    pub(crate) fn new(max_entries: usize, max_in_flight: usize) -> Self {
        Self {
            state: Mutex::new(CoalesceState {
                table: LruTable::new(max_entries, FxHashMap::default()),
                in_flight: FxHashMap::default(),
            }),
            max_in_flight,
            _outcome: std::marker::PhantomData,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn get(&self, key: &K, now: T) -> Option<V> {
        self.get_by(key, now)
    }

    pub(crate) fn get_by<Q>(&self, key: &Q, now: T) -> Option<V>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        self.state
            .lock()
            .expect("DNS cache poisoned")
            .table
            .get_borrowed(key, now)
            .cloned()
    }

    #[allow(dead_code)]
    pub(crate) fn insert(&self, key: K, value: V, expires_at: T, now: T) {
        self.state
            .lock()
            .expect("DNS cache poisoned")
            .table
            .insert(key, value, expires_at, now);
    }

    #[allow(dead_code)]
    pub(crate) fn remove(&self, key: &K) -> bool {
        self.state
            .lock()
            .expect("DNS cache poisoned")
            .table
            .remove(key)
    }

    #[allow(dead_code)]
    pub(crate) fn lookup_or_join(
        cache: &Arc<Self>,
        key: K,
        now: T,
    ) -> LookupDecision<V, LeaderGuard<K, V, T, O, F>, F::Waiter> {
        Self::lookup_or_join_with(cache, &key, || key.clone(), now)
    }

    pub(crate) fn lookup_or_join_with<Q>(
        cache: &Arc<Self>,
        lookup: &Q,
        make_key: impl FnOnce() -> K,
        now: T,
    ) -> LookupDecision<V, LeaderGuard<K, V, T, O, F>, F::Waiter>
    where
        K: Borrow<Q>,
        Q: ?Sized + Eq + Hash,
    {
        let mut state = cache.state.lock().expect("DNS cache poisoned");
        if let Some(hit) = state.table.get_borrowed(lookup, now).cloned() {
            return LookupDecision::Hit(hit);
        }
        if let Some(existing) = state.in_flight.get(lookup) {
            return LookupDecision::Follower(F::subscribe(existing));
        }
        let key = make_key();
        let flight = Arc::new(F::new_flight());
        let registered = if state.in_flight.len() < cache.max_in_flight {
            state.in_flight.insert(key.clone(), Arc::clone(&flight));
            true
        } else {
            false
        };
        LookupDecision::Leader(LeaderGuard {
            cache: Arc::clone(cache),
            key,
            flight,
            registered,
            finished: false,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.state.lock().expect("DNS cache poisoned").table.len()
    }

    #[allow(dead_code)]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.state
            .lock()
            .expect("DNS cache poisoned")
            .in_flight
            .len()
    }
}
