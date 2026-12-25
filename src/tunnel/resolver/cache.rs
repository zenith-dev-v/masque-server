//! Bounded, TTL-clamped shared DNS cache with cancel-safe in-flight coalescing.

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
        let key = CacheKey {
            name: name.to_owned(),
            qtype,
        };
        self.inner.get(&key, now)
    }

    pub(super) fn lookup_or_join(
        &self,
        key: CacheKey,
        now: Instant,
    ) -> LookupDecision<CacheValue, SharedLeaderGuard, InFlightWaiter> {
        match CoalesceCache::lookup_or_join(&self.inner, key, now) {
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
