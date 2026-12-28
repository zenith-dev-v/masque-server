//! Bounded, TTL-clamped shared DNS cache with cancel-safe in-flight coalescing.

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use super::cache_core::{effective_negative_ttl_secs, effective_positive_ttl_secs};
use super::coalesce::{
    CacheWrite, CancelOutcome, CoalesceCache, FlightSignal, LeaderGuard, LookupDecision,
};
use crate::dns::RecordType;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub(super) name: String,
    pub(super) qtype: RecordType,
}

trait CacheKeyRef {
    fn as_parts(&self) -> (&str, RecordType);
}

impl CacheKeyRef for CacheKey {
    #[inline]
    fn as_parts(&self) -> (&str, RecordType) {
        (self.name.as_str(), self.qtype)
    }
}

struct BorrowedCacheKey<'a>(&'a str, RecordType);

impl CacheKeyRef for BorrowedCacheKey<'_> {
    #[inline]
    fn as_parts(&self) -> (&str, RecordType) {
        (self.0, self.1)
    }
}

impl<'a> Borrow<dyn CacheKeyRef + 'a> for CacheKey {
    #[inline]
    fn borrow(&self) -> &(dyn CacheKeyRef + 'a) {
        self
    }
}

impl PartialEq for dyn CacheKeyRef + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_parts() == other.as_parts()
    }
}

impl Eq for dyn CacheKeyRef + '_ {}

impl Hash for dyn CacheKeyRef + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_parts().hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CacheValue {
    Addresses(Arc<[IpAddr]>),
    Negative,
}

#[derive(Debug, Clone)]
pub(super) enum InFlightOutcome {
    Addresses(Arc<[IpAddr]>),
    Negative,
    SnapshotIncomplete(String),
    TimedOut(String),
    IoError(ErrorKind, String),
    LeaderCancelled,
}

impl CancelOutcome for InFlightOutcome {
    fn cancelled() -> Self {
        Self::LeaderCancelled
    }
}

pub(super) struct WatchFlight(watch::Sender<Option<InFlightOutcome>>);

pub(super) struct InFlightWaiter(watch::Receiver<Option<InFlightOutcome>>);

impl InFlightWaiter {
    pub(super) async fn wait(mut self) -> InFlightOutcome {
        loop {
            if let Some(outcome) = self.0.borrow_and_update().clone() {
                return outcome;
            }
            if self.0.changed().await.is_err() {
                return InFlightOutcome::LeaderCancelled;
            }
        }
    }
}

impl FlightSignal<InFlightOutcome> for WatchFlight {
    type Waiter = InFlightWaiter;

    fn new_flight() -> Self {
        let (tx, _) = watch::channel(None);
        Self(tx)
    }

    fn subscribe(flight: &Arc<Self>) -> Self::Waiter {
        InFlightWaiter(flight.0.subscribe())
    }

    fn publish(&self, outcome: InFlightOutcome) {
        self.0.send_replace(Some(outcome));
    }
}

type InnerCache = CoalesceCache<CacheKey, CacheValue, Instant, InFlightOutcome, WatchFlight>;
type InnerLeader = LeaderGuard<CacheKey, CacheValue, Instant, InFlightOutcome, WatchFlight>;

pub(super) struct SharedLeaderGuard {
    inner: InnerLeader,
    max_ttl_secs: u64,
    negative_ttl_secs: u64,
}

impl SharedLeaderGuard {
    pub(super) fn complete_positive(
        self,
        addrs: Arc<[IpAddr]>,
        wire_min_ttl: Option<u32>,
        now: Instant,
    ) {
        let write = positive_cache_write(&addrs, wire_min_ttl, self.max_ttl_secs, now);
        self.inner
            .complete(InFlightOutcome::Addresses(addrs), write, now);
    }

    pub(super) fn complete_negative(self, wire_min_ttl: Option<u32>, now: Instant) {
        let write = negative_cache_write(wire_min_ttl, self.negative_ttl_secs, now);
        self.inner.complete(InFlightOutcome::Negative, write, now);
    }

    pub(super) fn complete_error(self, outcome: InFlightOutcome, now: Instant) {
        self.inner
            .complete(outcome, CacheWrite::LeaveUnchanged, now);
    }
}

fn positive_cache_write(
    addrs: &Arc<[IpAddr]>,
    wire_min_ttl: Option<u32>,
    max_ttl_secs: u64,
    now: Instant,
) -> CacheWrite<CacheValue, Instant> {
    if addrs.is_empty() {
        return CacheWrite::Invalidate;
    }
    let Some(ttl_secs) = effective_positive_ttl_secs(wire_min_ttl, max_ttl_secs) else {
        return CacheWrite::Invalidate;
    };
    let Some(expires_at) = now.checked_add(Duration::from_secs(ttl_secs)) else {
        return CacheWrite::Invalidate;
    };
    CacheWrite::Store {
        value: CacheValue::Addresses(Arc::clone(addrs)),
        expires_at,
    }
}

fn negative_cache_write(
    wire_min_ttl: Option<u32>,
    negative_ttl_secs: u64,
    now: Instant,
) -> CacheWrite<CacheValue, Instant> {
    let Some(ttl_secs) = effective_negative_ttl_secs(wire_min_ttl, negative_ttl_secs) else {
        return CacheWrite::Invalidate;
    };
    let Some(expires_at) = now.checked_add(Duration::from_secs(ttl_secs)) else {
        return CacheWrite::Invalidate;
    };
    CacheWrite::Store {
        value: CacheValue::Negative,
        expires_at,
    }
}

/// Process-wide DNS cache shared across HTTP/2 and HTTP/3 listeners for one
/// `ResolverBudget`.
///
/// Target policy evaluation always runs per caller after cache lookup, so
/// caching never weakens per-listener or per-account ACL enforcement.
pub(super) struct SharedDnsCache {
    inner: Arc<InnerCache>,
    max_ttl_secs: u64,
    negative_ttl_secs: u64,
}

impl SharedDnsCache {
    pub(super) fn new(
        max_entries: usize,
        max_ttl_secs: u64,
        negative_ttl_secs: u64,
        max_in_flight: usize,
    ) -> Self {
        Self {
            inner: Arc::new(CoalesceCache::new(max_entries, max_in_flight)),
            max_ttl_secs,
            negative_ttl_secs,
        }
    }

    pub(super) fn get(&self, name: &str, qtype: RecordType, now: Instant) -> Option<CacheValue> {
        let lookup = BorrowedCacheKey(name, qtype);
        self.inner.get_by(&lookup as &dyn CacheKeyRef, now)
    }

    pub(super) fn lookup_or_join(
        &self,
        name: &str,
        qtype: RecordType,
        now: Instant,
    ) -> LookupDecision<CacheValue, SharedLeaderGuard, InFlightWaiter> {
        let lookup = BorrowedCacheKey(name, qtype);
        match CoalesceCache::lookup_or_join_with(
            &self.inner,
            &lookup as &dyn CacheKeyRef,
            || CacheKey {
                name: name.to_owned(),
                qtype,
            },
            now,
        ) {
            LookupDecision::Hit(value) => LookupDecision::Hit(value),
            LookupDecision::Leader(inner) => LookupDecision::Leader(SharedLeaderGuard {
                inner,
                max_ttl_secs: self.max_ttl_secs,
                negative_ttl_secs: self.negative_ttl_secs,
            }),
            LookupDecision::Follower(waiter) => LookupDecision::Follower(waiter),
        }
    }

    #[cfg(test)]
    pub(super) fn insert_positive(
        &self,
        name: String,
        qtype: RecordType,
        addrs: Arc<[IpAddr]>,
        wire_min_ttl: Option<u32>,
        now: Instant,
    ) {
        let key = CacheKey { name, qtype };
        match positive_cache_write(&addrs, wire_min_ttl, self.max_ttl_secs, now) {
            CacheWrite::LeaveUnchanged => {}
            CacheWrite::Invalidate => {
                self.inner.remove(&key);
            }
            CacheWrite::Store { value, expires_at } => {
                self.inner.insert(key, value, expires_at, now);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn insert_negative(
        &self,
        name: String,
        qtype: RecordType,
        wire_min_ttl: Option<u32>,
        now: Instant,
    ) {
        let key = CacheKey { name, qtype };
        match negative_cache_write(wire_min_ttl, self.negative_ttl_secs, now) {
            CacheWrite::LeaveUnchanged => {}
            CacheWrite::Invalidate => {
                self.inner.remove(&key);
            }
            CacheWrite::Store { value, expires_at } => {
                self.inner.insert(key, value, expires_at, now);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.inner.len()
    }

    #[cfg(test)]
    pub(super) fn in_flight_len(&self) -> usize {
        self.inner.in_flight_len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fxhash::FxHashMap;

    #[test]
    fn borrowed_cache_key_matches_owned_hash_and_equality() {
        let mut map = FxHashMap::default();
        for (idx, (name, qtype)) in [
            ("alpha.example.test", RecordType::A),
            ("alpha.example.test", RecordType::Aaaa),
            ("beta.example.test", RecordType::A),
        ]
        .into_iter()
        .enumerate()
        {
            map.insert(
                CacheKey {
                    name: name.to_owned(),
                    qtype,
                },
                idx,
            );
        }
        let k1 = BorrowedCacheKey("alpha.example.test", RecordType::A);
        let k2 = BorrowedCacheKey("alpha.example.test", RecordType::Aaaa);
        let k3 = BorrowedCacheKey("beta.example.test", RecordType::A);
        let k_miss = BorrowedCacheKey("missing.example.test", RecordType::A);
        assert_eq!(map.get(&k1 as &dyn CacheKeyRef), Some(&0));
        assert_eq!(map.get(&k2 as &dyn CacheKeyRef), Some(&1));
        assert_eq!(map.get(&k3 as &dyn CacheKeyRef), Some(&2));
        assert_eq!(map.get(&k_miss as &dyn CacheKeyRef), None);
    }
}
