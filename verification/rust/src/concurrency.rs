//! Two-worker checks over production critical sections with Loom locks.
use crate::account::quota::{AccountKey, AccountTunnelLimiter};
use crate::admission::SourceAdmissionLimiter;
use crate::routing::{RouteTarget, RoutingSnapshot, SharedRoutingTable, TunnelOwner};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use std::net::{IpAddr, Ipv4Addr};

fn explore(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.max_threads = 3;
    builder.preemption_bound = Some(2);
    builder.check(f);
}

pub fn routing_publication(overflow: bool) {
    explore(move || {
        let shared = Arc::new(SharedRoutingTable::new());
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let old = TunnelOwner {
            conn_id: 0,
            stream_id: 0,
        };
        let fresh = TunnelOwner {
            conn_id: 1,
            stream_id: 0,
        };
        shared.insert_targets(
            &[addr],
            &RouteTarget::Http3 {
                owner: old,
                shard: 0,
            },
        );
        let mut snapshot = RoutingSnapshot::default();
        assert_eq!(snapshot.refresh(&shared).lookup(&addr), Some(&old));
        let writer = Arc::clone(&shared);
        let task = loom::thread::spawn(move || {
            // The oldest delta must already be gone when the reader catches up.
            // The snapshot must still observe the replacement through a full clone.
            let mut addresses = vec![addr];
            if overflow {
                addresses.extend(
                    (0..=crate::routing::MAX_ROUTING_DELTAS as u32)
                        .map(|i| IpAddr::V4(Ipv4Addr::from(0x7f000100 + i))),
                );
            }
            writer.insert_targets(
                &addresses,
                &RouteTarget::Http3 {
                    owner: fresh,
                    shard: 1,
                },
            );
            writer.remove_owned(&[addr], &old);
        });
        let observed = snapshot.refresh(&shared).lookup(&addr);
        assert!(observed == Some(&old) || observed == Some(&fresh));
        task.join().unwrap();
        assert_eq!(snapshot.refresh(&shared).lookup(&addr), Some(&fresh));
    });
}

pub fn migration_accounting(same_bucket: bool) {
    explore(move || {
        let admissions = SourceAdmissionLimiter::new(1);
        let a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        use std::hash::BuildHasher;
        let hash = crate::AdmissionHash::default();
        let bucket = |ip| hash.hash_one(ip) as usize % crate::admission::SOURCE_BUCKETS;
        let b = (1..=254)
            .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
            .find(|&ip| (bucket(ip) == bucket(a)) == same_bucket)
            .unwrap();
        let mut first = admissions.try_acquire(a).unwrap();
        let mut second = admissions.try_acquire(b).unwrap();
        let task = loom::thread::spawn(move || {
            let moved = second.try_rebind(a);
            assert_eq!(second.source(), if moved { a } else { b });
        });
        let moved = first.try_rebind(b);
        assert_eq!(first.source(), if moved { b } else { a });
        drop(first);
        task.join().unwrap();
        let (_a, _b) = (
            admissions.try_acquire(a).unwrap(),
            admissions.try_acquire(b).unwrap(),
        );
        assert!(admissions.try_acquire(a).is_none() && admissions.try_acquire(b).is_none());
    });
}

pub fn account_tunnel_quota_concurrency(cap: usize) {
    fn attempt(limiter: &AccountTunnelLimiter, key: AccountKey, cap: usize, active: &AtomicUsize) {
        if let Some(guard) = limiter.try_acquire(key, Some(cap)) {
            let prev = active.fetch_add(1, Ordering::SeqCst);
            assert!(prev < cap);
            loom::thread::yield_now();
            let before_drop = active.fetch_sub(1, Ordering::SeqCst);
            assert!(before_drop <= cap);
            drop(guard);
        }
    }

    explore(move || {
        let limiter = AccountTunnelLimiter::new();
        let alice = AccountKey::Basic {
            listener_index: 0,
            username: "alice".into(),
        };
        let bob = AccountKey::Basic {
            listener_index: 0,
            username: "bob".into(),
        };
        let bob_guard = limiter.try_acquire(bob.clone(), Some(1)).unwrap();
        let active = Arc::new(AtomicUsize::new(0));

        let l1 = limiter.clone();
        let k1 = alice.clone();
        let a1 = Arc::clone(&active);
        let t1 = loom::thread::spawn(move || attempt(&l1, k1, cap, &a1));

        let l2 = limiter.clone();
        let k2 = alice.clone();
        let a2 = Arc::clone(&active);
        let t2 = loom::thread::spawn(move || attempt(&l2, k2, cap, &a2));

        attempt(&limiter, alice.clone(), cap, &active);
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let mut drained = Vec::with_capacity(cap);
        for _ in 0..cap {
            drained.push(limiter.try_acquire(alice.clone(), Some(cap)).unwrap());
        }
        assert!(limiter.try_acquire(alice.clone(), Some(cap)).is_none());
        drop(drained);

        drop(bob_guard);
        let _bob_reacquired = limiter.try_acquire(bob, Some(1)).unwrap();
    });
}

pub fn account_tunnel_quota_shared_account_id_concurrency(cap: usize) {
    fn attempt(limiter: &AccountTunnelLimiter, key: AccountKey, cap: usize, active: &AtomicUsize) {
        if let Some(guard) = limiter.try_acquire(key, Some(cap)) {
            let prev = active.fetch_add(1, Ordering::SeqCst);
            assert!(prev < cap);
            loom::thread::yield_now();
            let before_drop = active.fetch_sub(1, Ordering::SeqCst);
            assert!(before_drop <= cap);
            drop(guard);
        }
    }

    explore(move || {
        let limiter = AccountTunnelLimiter::new();
        let shared = AccountKey::SharedBasic {
            account_id: "shared-ops".into(),
        };
        // Unrelated same-named Basic keys without account_id stay isolated from SharedBasic
        // and from each other across listener indices.
        let iso_l0 = AccountKey::Basic {
            listener_index: 0,
            username: "shared-ops".into(),
        };
        let iso_l1 = AccountKey::Basic {
            listener_index: 1,
            username: "shared-ops".into(),
        };
        let g0 = limiter.try_acquire(iso_l0.clone(), Some(1)).unwrap();
        let g1 = limiter.try_acquire(iso_l1.clone(), Some(1)).unwrap();
        assert!(limiter.try_acquire(iso_l0, Some(1)).is_none());
        assert!(limiter.try_acquire(iso_l1, Some(1)).is_none());

        let active = Arc::new(AtomicUsize::new(0));
        let l1 = limiter.clone();
        let k1 = shared.clone();
        let a1 = Arc::clone(&active);
        let t1 = loom::thread::spawn(move || attempt(&l1, k1, cap, &a1));

        let l2 = limiter.clone();
        let k2 = shared.clone();
        let a2 = Arc::clone(&active);
        let t2 = loom::thread::spawn(move || attempt(&l2, k2, cap, &a2));

        attempt(&limiter, shared.clone(), cap, &active);
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let mut drained = Vec::with_capacity(cap);
        for _ in 0..cap {
            drained.push(limiter.try_acquire(shared.clone(), Some(cap)).unwrap());
        }
        assert!(limiter.try_acquire(shared, Some(cap)).is_none());
        drop((drained, g0, g1));
    });
}

pub fn h2_ip_fin_drains_accepted_ptb_before_close(close_control_first: bool) {
    use crate::ip_mtu::H2IpDrainState;
    use loom::sync::Mutex;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct H2Queues {
        control: VecDeque<u8>,
        control_closed: bool,
        ptb: VecDeque<u8>,
        ptb_closed: bool,
        tun_returns: VecDeque<u8>,
        response_fin: bool,
        sent_control: usize,
        sent_ptb: usize,
    }

    explore(move || {
        let state = Arc::new(Mutex::new(H2Queues::default()));
        let producer = Arc::clone(&state);
        let prod_thread = loom::thread::spawn(move || {
            {
                let mut q = producer.lock().unwrap();
                q.control.push_back(1);
                q.ptb.push_back(2);
                q.ptb.push_back(3);
            }
            if close_control_first {
                producer.lock().unwrap().control_closed = true;
                loom::thread::yield_now();
                producer.lock().unwrap().ptb_closed = true;
            } else {
                producer.lock().unwrap().ptb_closed = true;
                loom::thread::yield_now();
                producer.lock().unwrap().control_closed = true;
            }
        });

        let tun = Arc::clone(&state);
        let tun_thread = loom::thread::spawn(move || {
            let mut q = tun.lock().unwrap();
            if !q.control_closed {
                q.tun_returns.push_back(9);
            }
        });

        let mut drain = H2IpDrainState::new();
        loop {
            if drain.is_finished() {
                state.lock().unwrap().response_fin = true;
                break;
            }
            let mut q = state.lock().unwrap();
            if drain.control_open {
                if let Some(_frame) = q.control.pop_front() {
                    q.sent_control += 1;
                    continue;
                }
                if q.control_closed {
                    drain.close_control();
                    continue;
                }
            }
            if drain.ptb_open {
                if let Some(_frame) = q.ptb.pop_front() {
                    q.sent_ptb += 1;
                    continue;
                }
                if q.ptb_closed {
                    drain.close_ptb();
                    continue;
                }
            }
            if drain.accepts_tun_returns()
                && let Some(_pkt) = q.tun_returns.pop_front()
            {
                continue;
            }
            drop(q);
            loom::thread::yield_now();
        }

        prod_thread.join().unwrap();
        tun_thread.join().unwrap();
        let final_state = state.lock().unwrap();
        assert!(final_state.response_fin);
        assert_eq!(final_state.sent_control, 1);
        assert_eq!(final_state.sent_ptb, 2);
        assert!(final_state.control.is_empty());
        assert!(final_state.ptb.is_empty());
    });
}

mod loom_tun_batch {
    use crate::tun_batch::{BatchSink, ForwardedBatch, PermitGuard, SlotPool};
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::sync::{Arc, Mutex};
    use std::collections::VecDeque;

    pub struct LoomPermit {
        in_use: Arc<AtomicUsize>,
        count: usize,
    }

    impl PermitGuard for LoomPermit {
        fn merge_permit(&mut self, mut other: Self) {
            self.count += other.count;
            other.count = 0;
        }
    }

    impl Drop for LoomPermit {
        fn drop(&mut self) {
            if self.count > 0 {
                let prev = self.in_use.fetch_sub(self.count, Ordering::SeqCst);
                assert!(prev >= self.count, "permit underflow");
            }
        }
    }

    #[derive(Clone)]
    pub struct LoomSlotPool {
        pub in_use: Arc<AtomicUsize>,
        pub cap: usize,
    }

    impl LoomSlotPool {
        pub fn new(cap: usize) -> Self {
            Self {
                in_use: Arc::new(AtomicUsize::new(0)),
                cap,
            }
        }
    }

    impl SlotPool for LoomSlotPool {
        type Guard = LoomPermit;

        fn try_acquire_slot(&self) -> Option<Self::Guard> {
            let mut cur = self.in_use.load(Ordering::SeqCst);
            loop {
                if cur >= self.cap {
                    return None;
                }
                match self.in_use.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        return Some(LoomPermit {
                            in_use: Arc::clone(&self.in_use),
                            count: 1,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    pub struct BoundedChannel<T> {
        queue: VecDeque<T>,
        cap: usize,
        closed: bool,
    }

    pub struct ChannelHandle<T>(Arc<Mutex<BoundedChannel<T>>>);

    impl<T> Clone for ChannelHandle<T> {
        fn clone(&self) -> Self {
            Self(Arc::clone(&self.0))
        }
    }

    impl<T> ChannelHandle<T> {
        pub fn new(cap: usize) -> Self {
            Self(Arc::new(Mutex::new(BoundedChannel {
                queue: VecDeque::new(),
                cap,
                closed: false,
            })))
        }

        pub fn try_recv(&self) -> Option<T> {
            self.0.lock().unwrap().queue.pop_front()
        }

        pub fn close_and_drain(&self) -> Vec<T> {
            let mut ch = self.0.lock().unwrap();
            ch.closed = true;
            ch.queue.drain(..).collect()
        }
    }

    impl<T> BatchSink<T> for ChannelHandle<T> {
        fn try_send_batch(&self, item: T) -> Result<(), T> {
            let mut ch = self.0.lock().unwrap();
            if ch.closed || ch.queue.len() >= ch.cap {
                return Err(item);
            }
            ch.queue.push_back(item);
            Ok(())
        }
    }

    pub type TestBatch = ForwardedBatch<u8, LoomPermit>;
}

pub fn forwarded_tun_batch_permits_conserved_under_partial_drain_and_backpressure() {
    use crate::tun_batch::{PendingBatch, drain_forwarded_batches, flush_batches, stage_packet};
    use loom_tun_batch::{ChannelHandle, LoomSlotPool, TestBatch};

    explore(|| {
        let pool = LoomSlotPool::new(2);
        let channel: ChannelHandle<TestBatch> = ChannelHandle::new(1);
        let delivered = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));

        let prod_pool = pool.clone();
        let prod_ch = channel.clone();
        let prod_drop = Arc::clone(&dropped);
        let producer = loom::thread::spawn(move || {
            let pools = [prod_pool];
            let sinks = [prod_ch];
            let mut pending = [PendingBatch::default()];
            // Stage two packets in one batch, then attempt a second round.
            for pkt in [1u8, 2u8] {
                stage_packet(
                    &pools,
                    0,
                    &mut pending,
                    || Some(pkt),
                    |_, n| {
                        prod_drop.fetch_add(n, Ordering::SeqCst);
                    },
                );
            }
            flush_batches(&sinks, &mut pending, |_, n| {
                prod_drop.fetch_add(n, Ordering::SeqCst);
            });
            loom::thread::yield_now();
            stage_packet(
                &pools,
                0,
                &mut pending,
                || Some(3u8),
                |_, n| {
                    prod_drop.fetch_add(n, Ordering::SeqCst);
                },
            );
            flush_batches(&sinks, &mut pending, |_, n| {
                prod_drop.fetch_add(n, Ordering::SeqCst);
            });
        });

        let cons_ch = channel.clone();
        let cons_deliv = Arc::clone(&delivered);
        let cons_drop = Arc::clone(&dropped);
        let consumer = loom::thread::spawn(move || {
            let mut remainder: Option<TestBatch> = None;
            for _ in 0..4 {
                let next = remainder.take().or_else(|| cons_ch.try_recv());
                if let Some(batch) = next {
                    remainder = drain_forwarded_batches(
                        batch,
                        1,
                        || cons_ch.try_recv(),
                        |_| {
                            cons_deliv.fetch_add(1, Ordering::SeqCst);
                        },
                    );
                }
                loom::thread::yield_now();
            }
            if let Some(batch) = remainder {
                cons_drop.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
            let leftover = cons_ch.close_and_drain();
            for batch in leftover {
                cons_drop.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
        assert_eq!(pool.in_use.load(Ordering::SeqCst), 0);
        assert_eq!(
            delivered.load(Ordering::SeqCst) + dropped.load(Ordering::SeqCst),
            3
        );
    });
}

pub fn forwarded_tun_batch_permits_reclaimed_on_receiver_shutdown() {
    use crate::tun_batch::{PendingBatch, flush_batches, stage_packet};
    use loom_tun_batch::{ChannelHandle, LoomSlotPool, TestBatch};

    explore(|| {
        let pool = LoomSlotPool::new(2);
        let channel: ChannelHandle<TestBatch> = ChannelHandle::new(2);
        let delivered = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));

        let prod_pool = pool.clone();
        let prod_ch = channel.clone();
        let prod_drop = Arc::clone(&dropped);
        let producer = loom::thread::spawn(move || {
            let pools = [prod_pool];
            let sinks = [prod_ch];
            let mut pending = [PendingBatch::default()];
            for pkt in [10u8, 11u8] {
                stage_packet(
                    &pools,
                    0,
                    &mut pending,
                    || Some(pkt),
                    |_, n| {
                        prod_drop.fetch_add(n, Ordering::SeqCst);
                    },
                );
                flush_batches(&sinks, &mut pending, |_, n| {
                    prod_drop.fetch_add(n, Ordering::SeqCst);
                });
            }
        });

        let cons_ch = channel.clone();
        let cons_deliv = Arc::clone(&delivered);
        let cons_drop = Arc::clone(&dropped);
        let consumer = loom::thread::spawn(move || {
            if let Some(batch) = cons_ch.try_recv() {
                cons_deliv.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
            for batch in cons_ch.close_and_drain() {
                cons_drop.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
        assert_eq!(pool.in_use.load(Ordering::SeqCst), 0);
        assert_eq!(
            delivered.load(Ordering::SeqCst) + dropped.load(Ordering::SeqCst),
            2
        );
    });
}

pub fn forwarded_tun_batch_invalid_packet_and_full_sink_release_permits() {
    use crate::tun_batch::{PendingBatch, flush_batches, stage_packet};
    use loom_tun_batch::{ChannelHandle, LoomSlotPool, TestBatch};

    explore(|| {
        let pool = LoomSlotPool::new(1);
        let channel: ChannelHandle<TestBatch> = ChannelHandle::new(1);
        let delivered = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));

        let prod_pool = pool.clone();
        let prod_ch = channel.clone();
        let prod_drop = Arc::clone(&dropped);
        let producer = loom::thread::spawn(move || {
            let pools = [prod_pool];
            let sinks = [prod_ch];
            let mut pending = [PendingBatch::default()];
            // Invalid header fails build(); permit must be returned immediately.
            stage_packet(
                &pools,
                0,
                &mut pending,
                || None::<u8>,
                |_, n| {
                    prod_drop.fetch_add(n, Ordering::SeqCst);
                },
            );
            // Valid packet should now succeed with the single permit.
            stage_packet(
                &pools,
                0,
                &mut pending,
                || Some(42u8),
                |_, n| {
                    prod_drop.fetch_add(n, Ordering::SeqCst);
                },
            );
            flush_batches(&sinks, &mut pending, |_, n| {
                prod_drop.fetch_add(n, Ordering::SeqCst);
            });
            // Immediate second packet tests full-sink / permit-contention release.
            stage_packet(
                &pools,
                0,
                &mut pending,
                || Some(43u8),
                |_, n| {
                    prod_drop.fetch_add(n, Ordering::SeqCst);
                },
            );
            flush_batches(&sinks, &mut pending, |_, n| {
                prod_drop.fetch_add(n, Ordering::SeqCst);
            });
        });

        let cons_ch = channel.clone();
        let cons_deliv = Arc::clone(&delivered);
        let cons_drop = Arc::clone(&dropped);
        let consumer = loom::thread::spawn(move || {
            if let Some(batch) = cons_ch.try_recv() {
                cons_deliv.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
            for batch in cons_ch.close_and_drain() {
                cons_drop.fetch_add(batch.packets.len(), Ordering::SeqCst);
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
        assert_eq!(pool.in_use.load(Ordering::SeqCst), 0);
        assert_eq!(
            delivered.load(Ordering::SeqCst) + dropped.load(Ordering::SeqCst),
            3
        );
    });
}

mod loom_dns_cache {
    use crate::resolver::coalesce::{CancelOutcome, CoalesceCache, FlightSignal};
    use loom::sync::{Arc, Condvar, Mutex};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Outcome {
        Addr(u8),
        Cancelled,
        Failed,
    }

    impl CancelOutcome for Outcome {
        fn cancelled() -> Self {
            Self::Cancelled
        }
    }

    pub(super) struct LoomFlight {
        cell: Mutex<Option<Outcome>>,
        cv: Condvar,
    }

    pub(super) struct LoomWaiter(Arc<LoomFlight>);

    impl LoomWaiter {
        pub(super) fn wait(self) -> Outcome {
            let mut guard = self.0.cell.lock().unwrap();
            while guard.is_none() {
                guard = self.0.cv.wait(guard).unwrap();
            }
            guard.unwrap()
        }
    }

    impl FlightSignal<Outcome> for LoomFlight {
        type Waiter = LoomWaiter;

        fn new_flight() -> Self {
            Self {
                cell: Mutex::new(None),
                cv: Condvar::new(),
            }
        }

        fn subscribe(flight: &Arc<Self>) -> Self::Waiter {
            LoomWaiter(Arc::clone(flight))
        }

        fn publish(&self, outcome: Outcome) {
            *self.cell.lock().unwrap() = Some(outcome);
            self.cv.notify_all();
        }
    }

    pub(super) type TestCache = CoalesceCache<u8, u8, u8, Outcome, LoomFlight>;
}

pub fn dns_coalesce_single_flight_and_cache_publication() {
    use crate::resolver::coalesce::{CacheWrite, LookupDecision};
    use loom_dns_cache::{Outcome, TestCache};

    explore(|| {
        let cache = Arc::new(TestCache::new(4, 4));
        let queries = Arc::new(AtomicUsize::new(0));
        let make_keys = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&cache);
        let q1 = Arc::clone(&queries);
        let m1 = Arc::clone(&make_keys);
        let t1 = loom::thread::spawn(move || {
            match TestCache::lookup_or_join_with(
                &c1,
                &1,
                || {
                    m1.fetch_add(1, Ordering::SeqCst);
                    1
                },
                0,
            ) {
                LookupDecision::Hit(v) => v,
                LookupDecision::Leader(guard) => {
                    q1.fetch_add(1, Ordering::SeqCst);
                    guard.complete(
                        Outcome::Addr(42),
                        CacheWrite::Store {
                            value: 42,
                            expires_at: 10,
                        },
                        0,
                    );
                    42
                }
                LookupDecision::Follower(waiter) => match waiter.wait() {
                    Outcome::Addr(v) => v,
                    other => panic!("unexpected follower outcome: {other:?}"),
                },
            }
        });

        let c2 = Arc::clone(&cache);
        let q2 = Arc::clone(&queries);
        let m2 = Arc::clone(&make_keys);
        let t2 = loom::thread::spawn(move || {
            match TestCache::lookup_or_join_with(
                &c2,
                &1,
                || {
                    m2.fetch_add(1, Ordering::SeqCst);
                    1
                },
                0,
            ) {
                LookupDecision::Hit(v) => v,
                LookupDecision::Leader(guard) => {
                    q2.fetch_add(1, Ordering::SeqCst);
                    guard.complete(
                        Outcome::Addr(42),
                        CacheWrite::Store {
                            value: 42,
                            expires_at: 10,
                        },
                        0,
                    );
                    42
                }
                LookupDecision::Follower(waiter) => match waiter.wait() {
                    Outcome::Addr(v) => v,
                    other => panic!("unexpected follower outcome: {other:?}"),
                },
            }
        });

        assert_eq!(t1.join().unwrap(), 42);
        assert_eq!(t2.join().unwrap(), 42);
        assert_eq!(queries.load(Ordering::SeqCst), 1);
        assert_eq!(make_keys.load(Ordering::SeqCst), 1);
        assert_eq!(cache.in_flight_len(), 0);
        // Warm cache hit must never invoke make_key.
        let mut hit_made_key = false;
        assert!(matches!(
            TestCache::lookup_or_join_with(
                &cache,
                &1,
                || {
                    hit_made_key = true;
                    1
                },
                0
            ),
            LookupDecision::Hit(42)
        ));
        assert!(!hit_made_key);
        assert_eq!(cache.get(&1, 0), Some(42));
    });
}

pub fn dns_coalesce_leader_cancel_wakes_and_elects_replacement() {
    use crate::resolver::coalesce::{CacheWrite, LookupDecision};
    use loom_dns_cache::{Outcome, TestCache};

    explore(|| {
        let cache = Arc::new(TestCache::new(4, 4));
        let LookupDecision::Leader(first_leader) = TestCache::lookup_or_join(&cache, 7, 0) else {
            panic!("initial caller must be leader");
        };
        let LookupDecision::Follower(waiter) = TestCache::lookup_or_join(&cache, 7, 0) else {
            panic!("second caller must join first leader");
        };

        let c_follower = Arc::clone(&cache);
        let follower = loom::thread::spawn(move || {
            let outcome = waiter.wait();
            assert_eq!(outcome, Outcome::Cancelled);
            match TestCache::lookup_or_join(&c_follower, 7, 0) {
                LookupDecision::Hit(v) => v,
                LookupDecision::Leader(guard) => {
                    guard.complete(
                        Outcome::Addr(99),
                        CacheWrite::Store {
                            value: 99,
                            expires_at: 10,
                        },
                        0,
                    );
                    99
                }
                LookupDecision::Follower(w) => match w.wait() {
                    Outcome::Addr(v) => v,
                    other => panic!("unexpected retry outcome: {other:?}"),
                },
            }
        });

        drop(first_leader);
        let c_late = Arc::clone(&cache);
        let late = loom::thread::spawn(move || match TestCache::lookup_or_join(&c_late, 7, 0) {
            LookupDecision::Hit(v) => v,
            LookupDecision::Leader(guard) => {
                guard.complete(
                    Outcome::Addr(99),
                    CacheWrite::Store {
                        value: 99,
                        expires_at: 10,
                    },
                    0,
                );
                99
            }
            LookupDecision::Follower(w) => match w.wait() {
                Outcome::Addr(v) => v,
                other => panic!("unexpected late outcome: {other:?}"),
            },
        });

        assert_eq!(follower.join().unwrap(), 99);
        assert_eq!(late.join().unwrap(), 99);
        assert_eq!(cache.in_flight_len(), 0);
        assert_eq!(cache.get(&7, 0), Some(99));
    });
}

pub fn dns_coalesce_zero_ttl_invalidates_stale_and_never_caches() {
    use crate::resolver::coalesce::{CacheWrite, LookupDecision};
    use loom_dns_cache::{Outcome, TestCache};

    explore(|| {
        let cache = Arc::new(TestCache::new(4, 4));
        // Seed a stale unexpired entry; a fresh lookup at t=5 returns zero-TTL and must remove it.
        cache.insert(3, 11, 10, 0);
        let LookupDecision::Leader(leader) = TestCache::lookup_or_join(&cache, 3, 10) else {
            panic!("expired entry must elect a leader");
        };
        let LookupDecision::Follower(waiter) = TestCache::lookup_or_join(&cache, 3, 10) else {
            panic!("second caller must join leader");
        };

        let t_leader = loom::thread::spawn(move || {
            leader.complete(Outcome::Addr(22), CacheWrite::Invalidate, 10);
        });
        let t_waiter = loom::thread::spawn(move || waiter.wait());

        t_leader.join().unwrap();
        assert_eq!(t_waiter.join().unwrap(), Outcome::Addr(22));
        assert_eq!(cache.in_flight_len(), 0);
        assert_eq!(cache.get(&3, 10), None);
        assert_eq!(cache.len(), 0);
    });
}

pub fn dns_coalesce_error_and_incomplete_never_cached_and_propagate() {
    use crate::resolver::coalesce::{CacheWrite, LookupDecision};
    use loom_dns_cache::{Outcome, TestCache};

    explore(|| {
        let cache = Arc::new(TestCache::new(4, 4));
        let LookupDecision::Leader(leader) = TestCache::lookup_or_join(&cache, 5, 0) else {
            panic!("first caller must be leader");
        };
        let LookupDecision::Follower(waiter) = TestCache::lookup_or_join(&cache, 5, 0) else {
            panic!("second caller must join leader");
        };

        let t_leader = loom::thread::spawn(move || {
            leader.complete(Outcome::Failed, CacheWrite::LeaveUnchanged, 0);
        });
        let t_waiter = loom::thread::spawn(move || waiter.wait());

        t_leader.join().unwrap();
        assert_eq!(t_waiter.join().unwrap(), Outcome::Failed);
        assert_eq!(cache.in_flight_len(), 0);
        assert_eq!(cache.get(&5, 0), None);
        assert_eq!(cache.len(), 0);
    });
}

pub fn dns_coalesce_in_flight_cap_and_follower_drop_safety() {
    use crate::resolver::coalesce::{CacheWrite, LookupDecision};
    use loom_dns_cache::{Outcome, TestCache};

    explore(|| {
        // Only 1 in-flight key may be tracked at a time; a second distinct key still completes safely.
        let cache = Arc::new(TestCache::new(4, 1));
        let LookupDecision::Leader(l1) = TestCache::lookup_or_join(&cache, 1, 0) else {
            panic!("first key must be leader");
        };
        let LookupDecision::Follower(f1) = TestCache::lookup_or_join(&cache, 1, 0) else {
            panic!("duplicate key must coalesce");
        };
        let LookupDecision::Leader(l2) = TestCache::lookup_or_join(&cache, 2, 0) else {
            panic!("overflow key must remain leader without stalling");
        };
        assert_eq!(cache.in_flight_len(), 1);

        // Follower drops without waiting; both leaders complete concurrently and reclaim slots.
        drop(f1);
        let t1 = loom::thread::spawn(move || {
            l1.complete(
                Outcome::Addr(10),
                CacheWrite::Store {
                    value: 10,
                    expires_at: 5,
                },
                0,
            );
        });
        let t2 = loom::thread::spawn(move || {
            l2.complete(
                Outcome::Addr(20),
                CacheWrite::Store {
                    value: 20,
                    expires_at: 5,
                },
                0,
            );
        });
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(cache.in_flight_len(), 0);
        assert_eq!(cache.get(&1, 0), Some(10));
        assert_eq!(cache.get(&2, 0), Some(20));
    });
}

pub fn doq_slot_concurrent_install_and_stale_eviction_never_drops_fresh_gen() {
    use crate::resolver::doq_slot::DoqSlotState;

    explore(|| {
        let slot: Arc<DoqSlotState<u8>> = Arc::new(DoqSlotState::new());
        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);

        let t1 = loom::thread::spawn(move || s1.install_or_get(1));
        let t2 = loom::thread::spawn(move || s2.install_or_get(2));

        let (g1, h1, cached1) = t1.join().unwrap();
        let (g2, h2, cached2) = t2.join().unwrap();
        // Both threads must converge on the exact same winning handle and generation.
        assert_eq!(g1, g2);
        assert_eq!(h1, h2);
        assert_ne!(cached1, cached2);

        // Evict winner, install fresh generation, then verify stale eviction is a no-op.
        assert!(slot.evict_if_generation(g1));
        let (g_fresh, h_fresh, was_cached) = slot.install_or_get(9);
        assert!(!was_cached);
        assert_ne!(g_fresh, g1);
        assert!(!slot.evict_if_generation(g1));
        assert_eq!(slot.get(), Some((g_fresh, h_fresh)));
    });
}

pub fn doq_slot_retry_policy_never_retries_fresh_or_invalid_data() {
    use crate::resolver::doq_slot::DoqSlotState;

    explore(|| {
        assert!(!DoqSlotState::<u8>::should_retry(false, false));
        assert!(!DoqSlotState::<u8>::should_retry(false, true));
        assert!(!DoqSlotState::<u8>::should_retry(true, true));
        assert!(DoqSlotState::<u8>::should_retry(true, false));

        // Concurrent stale evictions on the same generation succeed at most once.
        let slot: Arc<DoqSlotState<u8>> = Arc::new(DoqSlotState::new());
        let (g, _, was_cached) = slot.install_or_get(7);
        assert!(!was_cached);

        let s1 = Arc::clone(&slot);
        let s2 = Arc::clone(&slot);
        let t1 = loom::thread::spawn(move || s1.evict_if_generation(g));
        let t2 = loom::thread::spawn(move || s2.evict_if_generation(g));
        let e1 = t1.join().unwrap();
        let e2 = t2.join().unwrap();
        assert_ne!(e1, e2);
        assert_eq!(slot.get(), None);
    });
}
