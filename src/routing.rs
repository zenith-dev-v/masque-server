// Routing table for CONNECT-IP tunnels.
//
// Maps client-assigned IP addresses to (connection_id, stream_id) so that
// inbound packets from the TUN device can be forwarded to the correct tunnel.

use crate::shared_sync::Mutex;
use crate::shared_sync::atomic::{AtomicU64, Ordering};
use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::fxhash::FxHashMap;
use crate::metrics::ShardMetrics;

/// Identifies a specific tunnel within a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TunnelOwner {
    /// Process-unique identifier for the HTTP connection.
    pub conn_id: u64,
    /// The HTTP/2 or HTTP/3 stream ID that owns this tunnel.
    pub stream_id: u64,
}

#[derive(Clone)]
pub(crate) enum RouteTarget {
    Http3 {
        owner: TunnelOwner,
        shard: usize,
    },
    Http2 {
        owner: TunnelOwner,
        route: Arc<Http2TunRoute>,
    },
}

impl RouteTarget {
    fn owner(&self) -> &TunnelOwner {
        match self {
            Self::Http3 { owner, .. } | Self::Http2 { owner, .. } => owner,
        }
    }
}

pub(crate) struct Http2TunRoute {
    pub(crate) sender: mpsc::Sender<Bytes>,
    pub(crate) metrics: Arc<ShardMetrics>,
}

/// Maps client-assigned IP addresses to tunnel owners.
///
/// Used by the TUN reader to route inbound packets to the correct HTTP
/// connection and stream.
#[derive(Clone)]
pub struct RoutingTable {
    entries: FxHashMap<IpAddr, RouteTarget>,
}

pub(crate) const MAX_ROUTING_DELTAS: usize = 1024;

struct RoutingState {
    table: RoutingTable,
    generation: u64,
    deltas_base_gen: u64,
    deltas: VecDeque<(u64, IpAddr, Option<RouteTarget>)>,
}

/// Shared TUN return-routing map with generation-tracked deltas so steady-state
/// TUN readers resolve inbound batches without locking or cloning the map.
pub struct SharedRoutingTable {
    published_gen: AtomicU64,
    state: Mutex<RoutingState>,
}

impl Default for SharedRoutingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedRoutingTable {
    pub fn new() -> Self {
        Self {
            published_gen: AtomicU64::new(0),
            state: Mutex::new(RoutingState {
                table: RoutingTable::new(),
                generation: 0,
                deltas_base_gen: 0,
                deltas: VecDeque::with_capacity(MAX_ROUTING_DELTAS),
            }),
        }
    }

    pub(crate) fn insert_targets<'a>(
        &self,
        addrs: impl IntoIterator<Item = &'a IpAddr>,
        target: &RouteTarget,
    ) {
        let mut state = self.state.lock().expect("routing table poisoned");
        for &addr in addrs {
            state.table.insert_target(addr, target.clone());
            Self::record_delta(&mut state, addr, Some(target.clone()));
        }
        self.published_gen
            .store(state.generation, Ordering::Release);
    }

    pub(crate) fn remove_owned(&self, addrs: &[IpAddr], owner: &TunnelOwner) {
        if addrs.is_empty() {
            return;
        }
        let mut state = self.state.lock().expect("routing table poisoned");
        let mut changed = false;
        for &addr in addrs {
            if state
                .table
                .target(&addr)
                .is_some_and(|target| target.owner() == owner)
            {
                state.table.remove(&addr);
                Self::record_delta(&mut state, addr, None);
                changed = true;
            }
        }
        if changed {
            self.published_gen
                .store(state.generation, Ordering::Release);
        }
    }

    pub(crate) fn remove_owned_batch<'a>(
        &self,
        tunnels: impl IntoIterator<Item = (&'a [IpAddr], TunnelOwner)>,
    ) {
        let mut state = self.state.lock().expect("routing table poisoned");
        let mut changed = false;
        for (addrs, owner) in tunnels {
            for &addr in addrs {
                if state
                    .table
                    .target(&addr)
                    .is_some_and(|target| *target.owner() == owner)
                {
                    state.table.remove(&addr);
                    Self::record_delta(&mut state, addr, None);
                    changed = true;
                }
            }
        }
        if changed {
            self.published_gen
                .store(state.generation, Ordering::Release);
        }
    }

    fn record_delta(state: &mut RoutingState, addr: IpAddr, target: Option<RouteTarget>) {
        state.generation += 1;
        let generation = state.generation;
        if state.deltas.len() == MAX_ROUTING_DELTAS {
            state.deltas.pop_front();
            state.deltas_base_gen = state
                .deltas
                .front()
                .map_or(generation - 1, |(front_gen, _, _)| front_gen - 1);
        }
        state.deltas.push_back((generation, addr, target));
    }
}

/// Thread-local routing cache refreshed incrementally via generation checks.
#[derive(Default)]
pub struct RoutingSnapshot {
    generation: u64,
    table: RoutingTable,
}

impl RoutingSnapshot {
    pub(crate) fn refresh(&mut self, shared: &SharedRoutingTable) -> &RoutingTable {
        let published = shared.published_gen.load(Ordering::Acquire);
        if self.generation == published {
            return &self.table;
        }
        let state = shared.state.lock().expect("routing table poisoned");
        if self.generation >= state.deltas_base_gen
            && state.generation.saturating_sub(self.generation) <= state.deltas.len() as u64
        {
            for (delta_gen, addr, target) in &state.deltas {
                if *delta_gen > self.generation {
                    match target {
                        Some(target) => self.table.insert_target(*addr, target.clone()),
                        None => {
                            self.table.remove(addr);
                        }
                    }
                }
            }
        } else {
            self.table = state.table.clone();
        }
        self.generation = state.generation;
        &self.table
    }
}

impl RoutingTable {
    pub fn new() -> Self {
        Self {
            entries: FxHashMap::default(),
        }
    }

    /// Insert a route for an address. Returns the previous owner if the address
    /// was already routed.
    pub fn insert(&mut self, addr: IpAddr, owner: TunnelOwner) -> Option<TunnelOwner> {
        self.entries
            .insert(addr, RouteTarget::Http3 { owner, shard: 0 })
            .map(|entry| *entry.owner())
    }

    pub(crate) fn insert_target(&mut self, addr: IpAddr, target: RouteTarget) {
        self.entries.insert(addr, target);
    }

    /// Look up the tunnel owner for a destination IP.
    pub fn lookup(&self, addr: &IpAddr) -> Option<&TunnelOwner> {
        self.target(addr).map(RouteTarget::owner)
    }

    pub(crate) fn target(&self, addr: &IpAddr) -> Option<&RouteTarget> {
        self.entries.get(addr)
    }

    /// Remove a single route. Returns the removed owner if present.
    pub fn remove(&mut self, addr: &IpAddr) -> Option<TunnelOwner> {
        self.entries.remove(addr).map(|entry| *entry.owner())
    }

    /// Remove the routes for `addrs`, but only where the current owner matches
    /// `owner`.
    ///
    /// This is the teardown path used by the server: a tunnel already tracks
    /// its own assigned addresses, so removing them by key costs O(addrs)
    /// rather than a full scan of the table. The owner check keeps a stale
    /// teardown from evicting a route that has since been reassigned.
    pub fn remove_owned(&mut self, addrs: &[IpAddr], owner: &TunnelOwner) {
        for addr in addrs {
            if let Entry::Occupied(entry) = self.entries.entry(*addr)
                && entry.get().owner() == owner
            {
                entry.remove();
            }
        }
    }

    /// Remove all routes owned by a specific tunnel.
    /// Returns the addresses that were removed.
    ///
    /// Scans the whole table; prefer [`RoutingTable::remove_owned`] when the
    /// caller already knows the addresses.
    pub fn remove_by_owner(&mut self, owner: &TunnelOwner) -> Vec<IpAddr> {
        let mut removed = Vec::new();
        self.entries.retain(|addr, o| {
            if o.owner() == owner {
                removed.push(*addr);
                false
            } else {
                true
            }
        });
        removed
    }

    /// Remove all routes for a given connection (all streams).
    /// Returns the addresses that were removed.
    pub fn remove_by_connection(&mut self, conn_id: u64) -> Vec<IpAddr> {
        let mut removed = Vec::new();
        self.entries.retain(|addr, o| {
            if o.owner().conn_id == conn_id {
                removed.push(*addr);
                false
            } else {
                true
            }
        });
        removed
    }

    /// Number of active routes.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for RoutingTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn owner(conn: u64, stream: u64) -> TunnelOwner {
        TunnelOwner {
            conn_id: conn,
            stream_id: stream,
        }
    }

    // ── Basic operations ────────────────────────────────────────────

    #[test]
    fn new_table_is_empty() {
        let rt = RoutingTable::new();
        assert!(rt.is_empty());
        assert_eq!(rt.len(), 0);
    }

    #[test]
    fn insert_and_lookup() {
        let mut rt = RoutingTable::new();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let o = owner(1, 4);

        assert!(rt.insert(addr, o).is_none());
        assert_eq!(rt.lookup(&addr), Some(&o));
        assert_eq!(rt.len(), 1);
    }

    #[test]
    fn insert_replaces_existing() {
        let mut rt = RoutingTable::new();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let o1 = owner(1, 4);
        let o2 = owner(2, 8);

        rt.insert(addr, o1);
        let prev = rt.insert(addr, o2);
        assert_eq!(prev, Some(o1));
        assert_eq!(rt.lookup(&addr), Some(&o2));
        assert_eq!(rt.len(), 1);
    }

    #[test]
    fn lookup_missing_returns_none() {
        let rt = RoutingTable::new();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        assert!(rt.lookup(&addr).is_none());
    }

    #[test]
    fn remove_existing() {
        let mut rt = RoutingTable::new();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let o = owner(1, 4);

        rt.insert(addr, o);
        let removed = rt.remove(&addr);
        assert_eq!(removed, Some(o));
        assert!(rt.is_empty());
    }

    #[test]
    fn remove_missing_returns_none() {
        let mut rt = RoutingTable::new();
        assert!(rt.remove(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).is_none());
    }

    // ── IPv6 ────────────────────────────────────────────────────────

    #[test]
    fn ipv6_insert_and_lookup() {
        let mut rt = RoutingTable::new();
        let addr = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        let o = owner(5, 12);

        rt.insert(addr, o);
        assert_eq!(rt.lookup(&addr), Some(&o));
    }

    #[test]
    fn mixed_v4_v6() {
        let mut rt = RoutingTable::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));

        rt.insert(v4, owner(1, 4));
        rt.insert(v6, owner(1, 8));
        assert_eq!(rt.len(), 2);
        assert_eq!(rt.lookup(&v4).unwrap().stream_id, 4);
        assert_eq!(rt.lookup(&v6).unwrap().stream_id, 8);
    }

    // ── Bulk removal ────────────────────────────────────────────────

    #[test]
    fn remove_by_owner_single() {
        let mut rt = RoutingTable::new();
        let o = owner(1, 4);
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), o);
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), o);
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), owner(2, 4));

        let removed = rt.remove_by_owner(&o);
        assert_eq!(removed.len(), 2);
        assert_eq!(rt.len(), 1);
        // The remaining route belongs to conn 2
        assert_eq!(
            rt.lookup(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)))
                .unwrap()
                .conn_id,
            2
        );
    }

    #[test]
    fn remove_by_owner_no_match() {
        let mut rt = RoutingTable::new();
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), owner(1, 4));
        let removed = rt.remove_by_owner(&owner(99, 0));
        assert!(removed.is_empty());
        assert_eq!(rt.len(), 1);
    }

    #[test]
    fn remove_by_connection() {
        let mut rt = RoutingTable::new();
        // Two streams on connection 1
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), owner(1, 4));
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), owner(1, 8));
        // One stream on connection 2
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), owner(2, 4));

        let removed = rt.remove_by_connection(1);
        assert_eq!(removed.len(), 2);
        assert_eq!(rt.len(), 1);
    }

    #[test]
    fn remove_owned_removes_only_matching_owner() {
        let mut rt = RoutingTable::new();
        let mine = owner(1, 4);
        let theirs = owner(2, 4);
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let reassigned = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

        rt.insert(a, mine);
        rt.insert(b, mine);
        // Same address, but it now belongs to a different tunnel.
        rt.insert(reassigned, theirs);

        rt.remove_owned(&[a, b, reassigned], &mine);

        assert!(rt.lookup(&a).is_none());
        assert!(rt.lookup(&b).is_none());
        assert_eq!(rt.lookup(&reassigned), Some(&theirs));
    }

    #[test]
    fn remove_owned_ignores_unknown_addresses() {
        let mut rt = RoutingTable::new();
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), owner(1, 4));
        rt.remove_owned(&[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))], &owner(1, 4));
        assert_eq!(rt.len(), 1);
    }

    #[test]
    fn remove_by_connection_no_match() {
        let mut rt = RoutingTable::new();
        rt.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), owner(1, 4));
        let removed = rt.remove_by_connection(99);
        assert!(removed.is_empty());
        assert_eq!(rt.len(), 1);
    }

    // ── Default trait ───────────────────────────────────────────────

    #[test]
    fn default_is_empty() {
        let rt = RoutingTable::default();
        assert!(rt.is_empty());
    }

    #[test]
    fn routing_snapshot_tracks_deltas_stale_removals_and_overflow_sync() {
        let shared = SharedRoutingTable::new();
        let mut snapshot = RoutingSnapshot::default();
        assert!(snapshot.refresh(&shared).is_empty());

        let addr_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let addr_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let owner_1 = owner(1, 4);
        let owner_2 = owner(2, 4);

        shared.insert_targets(
            &[addr_a, addr_b],
            &RouteTarget::Http3 {
                owner: owner_1,
                shard: 0,
            },
        );
        let view = snapshot.refresh(&shared);
        assert_eq!(view.lookup(&addr_a), Some(&owner_1));
        assert_eq!(view.lookup(&addr_b), Some(&owner_1));
        assert_eq!(snapshot.generation, 2);

        // Reassign addr_a to owner_2, then try removing with stale owner_1.
        shared.insert_targets(
            &[addr_a],
            &RouteTarget::Http3 {
                owner: owner_2,
                shard: 1,
            },
        );
        let gen_before_stale = shared.published_gen.load(Ordering::Acquire);
        shared.remove_owned(&[addr_a], &owner_1);
        assert_eq!(
            shared.published_gen.load(Ordering::Acquire),
            gen_before_stale
        );
        assert_eq!(snapshot.refresh(&shared).lookup(&addr_a), Some(&owner_2));

        // Remove owned addresses, then overflow MAX_ROUTING_DELTAS to force full sync.
        shared.remove_owned(&[addr_b], &owner_1);
        assert!(snapshot.refresh(&shared).lookup(&addr_b).is_none());

        for offset in 0..(MAX_ROUTING_DELTAS + 50) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a01_0000 + offset as u32));
            shared.insert_targets(
                &[ip],
                &RouteTarget::Http3 {
                    owner: owner(10 + offset as u64, 4),
                    shard: 0,
                },
            );
        }
        let synced = snapshot.refresh(&shared);
        assert_eq!(synced.lookup(&addr_a), Some(&owner_2));
        assert!(synced.lookup(&addr_b).is_none());
        assert_eq!(
            synced.lookup(&IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0))),
            Some(&owner(10, 4))
        );
    }

    #[test]
    fn dst_shared_routing_table_multi_snapshot_delta_and_overflow_64_seeds() {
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

        let addrs: Vec<IpAddr> = (0u8..24)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 220, 0, i + 1)))
            .collect();
        let owners: Vec<TunnelOwner> = (0u64..8).map(|i| owner(i + 1, i * 4)).collect();

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x5c31_77a2_9e40_1b8d);
            let shared = SharedRoutingTable::new();
            let mut snaps = [
                RoutingSnapshot::default(),
                RoutingSnapshot::default(),
                RoutingSnapshot::default(),
                RoutingSnapshot::default(),
            ];
            let mut oracle: std::collections::BTreeMap<IpAddr, TunnelOwner> =
                std::collections::BTreeMap::new();
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            let metrics = crate::metrics::Metrics::new(false)
                .register_listener(
                    "127.0.0.1:443".parse().unwrap(),
                    "http2",
                    "none",
                    1,
                    false,
                    false,
                )
                .remove(0);

            for step in 0usize..400 {
                match rng.next_u64() % 10 {
                    0..=4 => {
                        let ip = addrs[rng.next_u64() as usize % addrs.len()];
                        let own = owners[rng.next_u64() as usize % owners.len()];
                        let target = if (rng.next_u64() & 1) == 1 {
                            RouteTarget::Http3 {
                                owner: own,
                                shard: 0,
                            }
                        } else {
                            RouteTarget::Http2 {
                                owner: own,
                                route: Arc::new(Http2TunRoute {
                                    sender: tx.clone(),
                                    metrics: Arc::clone(&metrics),
                                }),
                            }
                        };
                        shared.insert_targets(&[ip], &target);
                        oracle.insert(ip, own);
                    }
                    5 | 6 => {
                        let ip = addrs[rng.next_u64() as usize % addrs.len()];
                        let own = owners[rng.next_u64() as usize % owners.len()];
                        shared.remove_owned(&[ip], &own);
                        if oracle.get(&ip) == Some(&own) {
                            oracle.remove(&ip);
                        }
                    }
                    7 | 8 => {
                        let mut batch = Vec::new();
                        for _ in 0..3 {
                            let ip = addrs[rng.next_u64() as usize % addrs.len()];
                            let own = owners[rng.next_u64() as usize % owners.len()];
                            batch.push((ip, own));
                        }
                        shared.remove_owned_batch(
                            batch
                                .iter()
                                .map(|(ip, own)| (std::slice::from_ref(ip), *own)),
                        );
                        for (ip, own) in batch {
                            if oracle.get(&ip) == Some(&own) {
                                oracle.remove(&ip);
                            }
                        }
                    }
                    _ if step == 200 => {
                        // Burst past MAX_ROUTING_DELTAS to force lazy snapshot full-copy sync.
                        let burst_ip = IpAddr::V4(Ipv4Addr::new(10, 221, 0, 1));
                        let burst_owner = owner(999, 0);
                        for n in 0..(MAX_ROUTING_DELTAS + 16) {
                            let own = owner(1000 + n as u64, 4);
                            shared.insert_targets(
                                &[burst_ip],
                                &RouteTarget::Http3 {
                                    owner: own,
                                    shard: 0,
                                },
                            );
                            oracle.insert(burst_ip, own);
                        }
                        shared.remove_owned(&[burst_ip], &burst_owner);
                    }
                    _ => {}
                }

                // Refresh snapshots at different cadences (1, 8, 64, and end-only for snaps[3]).
                let checks = [
                    (0usize, true),
                    (1, (step & 7) == 7),
                    (2, (step & 63) == 63),
                    (3, step == 399),
                ];
                for (idx, do_refresh) in checks {
                    if !do_refresh {
                        continue;
                    }
                    let table = snaps[idx].refresh(&shared);
                    assert_eq!(
                        table.len(),
                        oracle.len(),
                        "seed={seed} step={step} snap={idx}"
                    );
                    for (&ip, &own) in &oracle {
                        assert_eq!(
                            table.lookup(&ip),
                            Some(&own),
                            "seed={seed} step={step} snap={idx} ip={ip}"
                        );
                    }
                    for ip in &addrs {
                        assert_eq!(
                            table.lookup(ip),
                            oracle.get(ip),
                            "seed={seed} step={step} snap={idx} ip={ip}"
                        );
                    }
                }
            }
        }
    }
}
