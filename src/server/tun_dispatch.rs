//! TUN device creation, CONNECT-IP lease helpers, and batch return dispatch.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context as _;
use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::{debug, error, warn};

use super::request::{self, ConnectRequest};
use super::{MAX_TUN_RECV_BATCH, Shared, WakeSender};
use crate::address_pool::PoolError;
use crate::capsule::{AssignedAddress, CapsuleFrame, IpAddress};
use crate::client_identity::ClientIdentity;
use crate::config::ServerConfig;
use crate::icmp::GatewayAddresses;
use crate::ip_packet;
use crate::policy::TargetPolicy;
use crate::routing::{Http2TunRoute, RouteTarget, RoutingSnapshot, TunnelOwner};
use crate::tun::{self, TunManager, TunRecvBatch};
use crate::tunnel::ip_scope::{ConnectIpScope, RouteAdvertisementError};

mod batch;

pub(crate) use self::batch::{
    BatchSink, ForwardedBatch, PendingBatch, PermitGuard, SlotPool, drain_forwarded_batches,
    flush_batches, stage_packet,
};

pub(super) type ForwardedTunBatch = ForwardedBatch<(TunnelOwner, Bytes), OwnedSemaphorePermit>;
pub(super) type PendingTunBatch = PendingBatch<(TunnelOwner, Bytes), OwnedSemaphorePermit>;

impl PermitGuard for OwnedSemaphorePermit {
    fn merge_permit(&mut self, other: Self) {
        self.merge(other);
    }
}

impl SlotPool for Arc<Semaphore> {
    type Guard = OwnedSemaphorePermit;

    fn try_acquire_slot(&self) -> Option<Self::Guard> {
        Arc::clone(self).try_acquire_owned().ok()
    }
}

impl<T> BatchSink<T> for WakeSender<T> {
    fn try_send_batch(&self, item: T) -> Result<(), T> {
        self.try_send(item).map_err(|error| error.into_inner())
    }
}

pub(super) enum IpLeaseError {
    PinnedConflict(PoolError),
    PoolExhausted,
}

impl Shared {
    /// Resolve a whole receive batch against one routing snapshot.
    pub(super) fn tun_targets(
        &self,
        snapshot: &mut RoutingSnapshot,
        batch: &TunRecvBatch,
        segments: usize,
    ) -> [Option<RouteTarget>; MAX_TUN_RECV_BATCH] {
        let routes = snapshot.refresh(&self.routing_table);
        let mut targets = std::array::from_fn(|_| None);
        for (index, target) in targets.iter_mut().take(segments).enumerate() {
            let Some(packet) = batch.packet(index) else {
                break;
            };
            if let Ok(destination) = ip_packet::dst_addr(packet) {
                *target = routes.target(&destination).cloned();
            }
        }
        targets
    }
}

/// Claim either matching pinned addresses for `identity` or dynamic addresses
/// matching the intersection of `scope` and `ip_policy`.
pub(super) fn lease_ip_addresses_for_scope(
    shared: &Shared,
    identity: Option<&ClientIdentity>,
    scope: ConnectIpScope,
    ip_policy: &TargetPolicy,
) -> Result<(Vec<IpAddr>, bool), IpLeaseError> {
    let (want_v4, want_v6) = scope.leased_families(ip_policy);
    if !want_v4 && !want_v6 {
        return Err(IpLeaseError::PoolExhausted);
    }
    if let Some(pinned) = identity.filter(|identity| identity.has_static_addresses()) {
        let addresses = claim_static_addresses_for_families(shared, pinned, want_v4, want_v6)
            .map_err(IpLeaseError::PinnedConflict)?;
        if addresses.is_empty() {
            return Err(IpLeaseError::PoolExhausted);
        }
        return Ok((addresses, true));
    }
    let addresses = allocate_pool_addresses_for_families(shared, want_v4, want_v6);
    if addresses.is_empty() {
        return Err(IpLeaseError::PoolExhausted);
    }
    Ok((addresses, false))
}

#[inline]
pub(super) fn validate_client_ip_packet(
    packet: &[u8],
    assigned_addrs: &[IpAddr],
    ip_policy: &TargetPolicy,
    scope: &ConnectIpScope,
    stream_id: u64,
    transport: &'static str,
) -> bool {
    let (header, upper_proto) = if scope.is_scoped() {
        match ip_packet::parse_egress_with_upper_protocol(packet) {
            Ok(parsed) => parsed,
            Err(error) => {
                debug!(stream_id, transport, %error, "invalid IP header in client packet");
                return false;
            }
        }
    } else {
        match ip_packet::parse_and_check_egress(packet) {
            Ok(header) => (header, None),
            Err(error) => {
                debug!(stream_id, transport, %error, "invalid IP header in client packet");
                return false;
            }
        }
    };
    let src_assigned = assigned_addrs.contains(&header.src);
    if !src_assigned {
        debug!(
            stream_id,
            transport,
            source = %header.src,
            "spoofed source address, dropping"
        );
        return false;
    }
    let dst_allowed_by_policy = ip_policy.is_allowed(header.dst);
    let dst_allowed_by_scope = !scope.is_scoped() || scope.allows_egress(header.dst, upper_proto);
    if !crate::account::rules::connect_ip_egress_allowed(
        src_assigned,
        dst_allowed_by_policy,
        dst_allowed_by_scope,
    ) {
        debug!(
            stream_id,
            transport,
            dst = %header.dst,
            ?upper_proto,
            "CONNECT-IP policy or scope denied egress packet"
        );
        return false;
    }
    true
}

#[inline]
pub(super) fn validate_tun_ip_packet(
    packet: &[u8],
    assigned_addrs: &[IpAddr],
    ip_policy: &TargetPolicy,
    scope: &ConnectIpScope,
    stream_id: u64,
    transport: &'static str,
) -> bool {
    let (header, upper_proto) = match ip_packet::parse_ingress_with_upper_protocol(packet) {
        Ok(parsed) => parsed,
        Err(error) => {
            debug!(stream_id, transport, %error, "invalid IP header in TUN packet");
            return false;
        }
    };
    let src_allowed_by_policy = ip_policy.is_allowed(header.src);
    let src_allowed_by_scope = !scope.is_scoped() || scope.allows_ingress(header.src, upper_proto);
    if crate::account::rules::connect_ip_ingress_allowed(
        src_allowed_by_policy,
        src_allowed_by_scope,
        false,
    ) {
        return true;
    }
    // RFC 9484 §6: ICMP errors from out-of-scope or policy-excluded transit
    // routers may traverse the tunnel when the quoted invoking packet matches an
    // allowed, in-scope outbound destination from this client's leased source address.
    let is_icmp = (header.version == 4 && upper_proto == Some(1))
        || (header.version == 6 && upper_proto == Some(58));
    let quoted_icmp_error_allowed = is_icmp
        && assigned_addrs.contains(&header.dst)
        && ip_packet::parse_icmp_error_embedded(packet).is_some_and(|embedded| {
            embedded.info.version == header.version
                && embedded.info.src == header.dst
                && ip_policy.is_allowed(embedded.info.dst)
                && (!scope.is_scoped()
                    || scope.allows_egress(embedded.info.dst, embedded.upper_protocol))
        });
    if crate::account::rules::connect_ip_ingress_allowed(
        src_allowed_by_policy,
        src_allowed_by_scope,
        quoted_icmp_error_allowed,
    ) {
        return true;
    }
    debug!(
        stream_id,
        transport,
        src = %header.src,
        ?upper_proto,
        "CONNECT-IP policy or scope denied ingress packet"
    );
    false
}

/// Take every matching address pinned to `identity`, or none of them.
fn claim_static_addresses_for_families(
    shared: &Shared,
    identity: &ClientIdentity,
    want_v4: bool,
    want_v6: bool,
) -> Result<Vec<IpAddr>, PoolError> {
    let selected: Vec<IpAddr> = identity
        .static_addresses()
        .filter(|addr| (addr.is_ipv4() && want_v4) || (addr.is_ipv6() && want_v6))
        .collect();
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut claimed = Vec::with_capacity(selected.len());

    for addr in selected {
        if let Err(e) = pool.claim(addr, &identity.key) {
            pool.release_all(&claimed);
            return Err(e);
        }
        claimed.push(addr);
    }

    Ok(claimed)
}

/// Take one address per configured & permitted family from the dynamic pool.
fn allocate_pool_addresses_for_families(
    shared: &Shared,
    want_v4: bool,
    want_v6: bool,
) -> Vec<IpAddr> {
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut addresses = Vec::with_capacity(2);

    if want_v4 && let Ok(v4) = pool.allocate_v4() {
        addresses.push(IpAddr::V4(v4));
    }
    if want_v6 && let Ok(v6) = pool.allocate_v6() {
        addresses.push(IpAddr::V6(v6));
    }

    addresses
}

/// Validate route capacity and family intersection, then encode the address
/// and route capsules shared by HTTP/2 and HTTP/3 CONNECT-IP setup.
pub(super) fn prepare_ip_setup_capsules(
    addresses: &[IpAddr],
    scope: &ConnectIpScope,
    ip_policy: &TargetPolicy,
) -> Result<Vec<u8>, RouteAdvertisementError> {
    let routes = scope.advertised_routes_for_lease(ip_policy, addresses)?;
    let assigned = addresses
        .iter()
        .map(|ip| match *ip {
            IpAddr::V4(ip) => AssignedAddress {
                request_id: 0,
                ip: IpAddress::V4(ip),
                prefix_len: 32,
            },
            IpAddr::V6(ip) => AssignedAddress {
                request_id: 0,
                ip: IpAddress::V6(ip),
                prefix_len: 128,
            },
        })
        .collect();

    let mut capsules = Vec::new();
    crate::capsule::encoder::encode(&CapsuleFrame::AddressAssign(assigned), &mut capsules);
    crate::capsule::encoder::encode(&CapsuleFrame::RouteAdvertisement(routes), &mut capsules);
    Ok(capsules)
}

/// A startup capability snapshot, not a host-egress or runtime I/O probe.
pub(super) fn connect_ip_capability(config: &ServerConfig, tun_available: bool) -> bool {
    tun_available
        && (!config.ip_proxy.ipv4_pool.is_empty() || !config.ip_proxy.ipv6_pool.is_empty())
        && config.ip_proxy.connect_protocols.iter().any(|protocol| {
            matches!(
                request::classify_connect_request(
                    b"CONNECT",
                    protocol.as_bytes(),
                    b"",
                    b"",
                    b"",
                    config
                ),
                Some(ConnectRequest::Ip { .. })
            )
        })
}

type PoolGatewayPair = (
    (Option<std::net::Ipv4Addr>, u8),
    (Option<std::net::Ipv6Addr>, u8),
);

fn parse_pool_gateways(config: &ServerConfig) -> anyhow::Result<PoolGatewayPair> {
    let v4 = if !config.ip_proxy.ipv4_pool.is_empty() {
        let net: ipnet::Ipv4Net = config
            .ip_proxy
            .ipv4_pool
            .parse()
            .map_err(|e| anyhow::anyhow!("bad v4 pool: {e}"))?;
        let gw_bits = u32::from(net.network()) | 1;
        (Some(std::net::Ipv4Addr::from(gw_bits)), net.prefix_len())
    } else {
        (None, 0)
    };

    let v6 = if !config.ip_proxy.ipv6_pool.is_empty() {
        let net: ipnet::Ipv6Net = config
            .ip_proxy
            .ipv6_pool
            .parse()
            .map_err(|e| anyhow::anyhow!("bad v6 pool: {e}"))?;
        let gw_bits = u128::from(net.network()) | 1;
        (Some(std::net::Ipv6Addr::from(gw_bits)), net.prefix_len())
    } else {
        (None, 0)
    };

    Ok((v4, v6))
}

/// Compute the configured TUN gateway addresses used as ICMP PTB sources.
pub(super) fn compute_tun_gateways(config: &ServerConfig) -> anyhow::Result<GatewayAddresses> {
    if !config.ip_proxy.enabled {
        return Ok(GatewayAddresses::default());
    }
    let ((ipv4, _), (ipv6, _)) = parse_pool_gateways(config)?;
    Ok(GatewayAddresses { ipv4, ipv6 })
}

/// Create the TUN device if the IP proxy is enabled.
pub(super) fn build_tun(config: &ServerConfig) -> anyhow::Result<Option<TunManager>> {
    if !config.ip_proxy.enabled {
        return Ok(None);
    }

    let ((v4_gw, v4_prefix), (v6_gw, v6_prefix)) = parse_pool_gateways(config)?;

    finish_tun_setup(
        config.ip_proxy.require_tun,
        TunManager::new(
            &config.ip_proxy.tun_name,
            config.ip_proxy.tun_mtu as u16,
            v4_gw,
            v4_prefix,
            v6_gw,
            v6_prefix,
            config.ip_proxy.tun_offload,
        ),
    )
}

/// Keep the failure policy testable without privileges or a real TUN device.
pub(super) fn finish_tun_setup<T>(
    required: bool,
    result: std::io::Result<T>,
) -> anyhow::Result<Option<T>> {
    match result {
        Ok(tun) => Ok(Some(tun)),
        Err(e) if required => {
            Err(e).context("ip_proxy.require_tun is true but TUN creation failed")
        }
        Err(e) => {
            warn!(%e, "failed to create TUN device — CONNECT-IP will be unavailable");
            Ok(None)
        }
    }
}

pub(super) fn stage_forwarded_tun_packet(
    tun_slots: &[Arc<Semaphore>],
    shard: usize,
    owner: TunnelOwner,
    packet: &[u8],
    pending: &mut [PendingTunBatch],
    on_drop: impl FnOnce(usize, usize),
) {
    stage_packet(
        tun_slots,
        shard,
        pending,
        || {
            // Only H3 routes reach this queue. The owning shard still validates
            // that the connection and tunnel are live before handing the frame to QUIC.
            let header = crate::datagram::DatagramHeader::new(owner.stream_id).ok()?;
            Some((owner, Bytes::from(header.encode(packet))))
        },
        on_drop,
    );
}

pub(super) fn flush_pending_tun_batches(
    tun_tx: &[WakeSender<ForwardedTunBatch>],
    pending: &mut [PendingTunBatch],
    on_drop: impl FnMut(usize, usize),
) {
    flush_batches(tun_tx, pending, on_drop);
}

pub(super) fn dispatch_tun_targets(
    targets: impl IntoIterator<Item = Option<RouteTarget>>,
    batch: &TunRecvBatch,
    tun_slots: &[Arc<Semaphore>],
    tun_tx: &[WakeSender<ForwardedTunBatch>],
    pending: &mut [PendingTunBatch],
    mut on_drop: impl FnMut(usize, usize),
) {
    for (index, target) in targets.into_iter().enumerate() {
        let (Some(target), Some(packet)) = (target, batch.packet(index)) else {
            continue;
        };
        match target {
            RouteTarget::Http3 { owner, shard } => {
                stage_forwarded_tun_packet(tun_slots, shard, owner, packet, pending, &mut on_drop);
            }
            RouteTarget::Http2 { route, .. } => relay_http2_tun_packet(&route, packet),
        }
    }
    flush_pending_tun_batches(tun_tx, pending, on_drop);
}

/// Own the shared TUN read side in HTTP/2-only processes and whenever Linux
/// HTTP/3 shards run on dedicated `io_uring` threads, delivering packets to both
/// bounded HTTP/3 shard inboxes (and waking sleeping rings) and HTTP/2 routes.
/// On portable Tokio HTTP/3 deployments without a dedicated dispatcher, shard 0
/// performs this read inline.
pub(super) async fn run_tun_dispatcher(
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tun = shared
        .tun
        .as_ref()
        .expect("TUN dispatcher requires a configured device");
    let device = tun.device();
    let mut batch = TunRecvBatch::new(tun.mtu());
    let mut routing_snapshot = RoutingSnapshot::default();
    let mut pending = Vec::new();
    pending.resize_with(shared.tun_tx.len(), PendingTunBatch::default);
    let _tun_reader = shared.enter_tun_reader();

    loop {
        let received = tokio::select! {
            biased;
            result = shutdown.wait_for(|requested| *requested) => {
                let _ = result;
                return Ok(());
            }
            result = tun::recv_batch(&device, &mut batch) => result,
        };

        let segments = match received {
            Ok(segments) => segments,
            Err(error) => {
                error!(%error, "TUN receive failed");
                continue;
            }
        };
        dispatch_tun_targets(
            shared.tun_targets(&mut routing_snapshot, &batch, segments),
            &batch,
            &shared.tun_slots,
            &shared.tun_tx,
            &mut pending,
            |shard, count| shared.record_tun_queue_drop(shard, count),
        );
    }
}

pub(super) fn relay_http2_tun_packet(route: &Http2TunRoute, packet: &[u8]) {
    match route.sender.try_reserve() {
        Ok(permit) => permit.send(Bytes::copy_from_slice(packet)),
        Err(_) => route.metrics.record_tun_queue_drop(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::Metrics;
    use tokio::sync::mpsc;

    #[test]
    fn invalid_forwarded_stream_returns_the_reserved_permit() {
        let slots = [Arc::new(Semaphore::new(1))];
        let mut pending = [PendingTunBatch::default()];
        let mut dropped = 0;
        stage_forwarded_tun_packet(
            &slots,
            0,
            TunnelOwner {
                conn_id: 3,
                stream_id: 1,
            },
            b"packet",
            &mut pending,
            |_, count| dropped += count,
        );
        assert_eq!(dropped, 1);
        assert_eq!(slots[0].available_permits(), 1);
        assert!(pending[0].packets.is_empty());
        assert!(pending[0].slots.is_none());
    }

    #[test]
    fn dispatch_tun_targets_routes_http3_and_http2_and_enforces_permits() {
        let h2_metrics = Metrics::new(false)
            .register_listener(
                "127.0.0.1:10000".parse().unwrap(),
                "http2",
                "none",
                1,
                false,
                false,
            )
            .remove(0);
        let (h2_tx, mut h2_rx) = mpsc::channel(4);
        let h2_route = Arc::new(Http2TunRoute {
            sender: h2_tx,
            metrics: h2_metrics,
        });

        let (tx0, mut rx0) = mpsc::channel(4);
        let (tx1, mut rx1) = mpsc::channel(4);
        let tun_tx = vec![WakeSender::from(tx0), WakeSender::from(tx1)];
        let tun_slots = vec![Arc::new(Semaphore::new(2)), Arc::new(Semaphore::new(0))];
        let mut pending = vec![PendingTunBatch::default(), PendingTunBatch::default()];

        let mut batch = TunRecvBatch::new(1280);
        batch.set_test_packet(0, b"pkt-s0-a");
        batch.set_test_packet(1, b"pkt-s1-drop");
        batch.set_test_packet(2, b"pkt-h2");
        batch.set_test_packet(3, b"pkt-s0-b");

        let owner0 = TunnelOwner {
            conn_id: 10,
            stream_id: 4,
        };
        let owner1 = TunnelOwner {
            conn_id: 11,
            stream_id: 8,
        };
        let owner2 = TunnelOwner {
            conn_id: 12,
            stream_id: 12,
        };
        let targets = [
            Some(RouteTarget::Http3 {
                owner: owner0,
                shard: 0,
            }),
            Some(RouteTarget::Http3 {
                owner: owner1,
                shard: 1,
            }),
            Some(RouteTarget::Http2 {
                owner: owner2,
                route: Arc::clone(&h2_route),
            }),
            Some(RouteTarget::Http3 {
                owner: owner0,
                shard: 0,
            }),
        ];

        let mut drops = Vec::new();
        dispatch_tun_targets(
            targets,
            &batch,
            &tun_slots,
            &tun_tx,
            &mut pending,
            |shard, count| drops.push((shard, count)),
        );

        assert_eq!(drops, vec![(1, 1)]);
        assert_eq!(tun_slots[0].available_permits(), 0);
        assert!(rx1.try_recv().is_err());
        assert_eq!(h2_rx.try_recv().unwrap().as_ref(), b"pkt-h2");

        let forwarded = rx0.try_recv().unwrap();
        let packets: Vec<_> = forwarded.packets.collect();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].0, owner0);
        assert_eq!(packets[0].1.as_ref(), b"\x01\x00pkt-s0-a");
        assert_eq!(packets[1].0, owner0);
        assert_eq!(packets[1].1.as_ref(), b"\x01\x00pkt-s0-b");
        drop(packets);
        drop(forwarded._slots);
        assert_eq!(tun_slots[0].available_permits(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dispatch_tun_targets_wakes_sleeping_io_uring_shard() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let wake = Arc::new(crate::net::quic_uring::ShardWake::new().unwrap());
        let mut uring = match crate::net::quic_uring::ShardUring::try_new(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            Arc::clone(&wake),
            1350,
            false,
            false,
        ) {
            Ok(uring) => uring,
            Err(_) => return,
        };
        let (tx, mut rx) = mpsc::channel(4);
        let tun_tx = vec![WakeSender::with_wake(tx, Some(Arc::clone(&wake)))];
        let tun_slots = vec![Arc::new(Semaphore::new(2))];
        let mut pending = vec![PendingTunBatch::default()];

        let mut batch = TunRecvBatch::new(1280);
        batch.set_test_packet(0, b"wake-pkt");
        let owner = TunnelOwner {
            conn_id: 1,
            stream_id: 0,
        };

        wake.enter_sleep();
        dispatch_tun_targets(
            [Some(RouteTarget::Http3 { owner, shard: 0 })],
            &batch,
            &tun_slots,
            &tun_tx,
            &mut pending,
            |_, _| panic!("unexpected drop"),
        );

        let started = std::time::Instant::now();
        uring
            .submit_and_wait(std::time::Duration::from_secs(2))
            .unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "io_uring submit_and_wait should wake immediately on TUN dispatch"
        );
        assert!(uring.has_completions());
        wake.leave_sleep();
        wake.drain();
        assert!(rx.try_recv().is_ok());
        // Drop `uring` before `socket` so the registered QUIC fd stays live during ring teardown.
        drop(uring);
    }

    fn v4_packet(
        src: std::net::Ipv4Addr,
        dst: std::net::Ipv4Addr,
        proto: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + body.len()];
        pkt[0] = 0x45;
        let len = u16::try_from(pkt.len()).unwrap();
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..].copy_from_slice(body);
        pkt
    }

    fn v6_packet(
        src: std::net::Ipv6Addr,
        dst: std::net::Ipv6Addr,
        next: u8,
        body: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + body.len()];
        pkt[0] = 0x60;
        let plen = u16::try_from(body.len()).unwrap();
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt[6] = next;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(body);
        pkt
    }

    #[test]
    fn scoped_tunnel_allows_icmp_and_quoted_out_of_scope_router_icmp_errors() {
        let client_v6: std::net::Ipv6Addr = "fd00::10".parse().unwrap();
        let allowed_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let router_v6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
        let blocked_v6: std::net::Ipv6Addr = "2001:db8:dead::99".parse().unwrap();

        let client_v4: std::net::Ipv4Addr = "100.64.0.10".parse().unwrap();
        let allowed_v4: std::net::Ipv4Addr = "198.51.100.1".parse().unwrap();
        let router_v4: std::net::Ipv4Addr = "192.0.2.254".parse().unwrap();
        let blocked_v4: std::net::Ipv4Addr = "203.0.113.99".parse().unwrap();

        let ip_policy = TargetPolicy::new(
            &["198.51.100.0/24".into(), "2001:db8::/48".into()],
            &["2001:db8::bad/128".into()],
        )
        .unwrap();

        let scope_v6 = ConnectIpScope::from_uri_target(&crate::uri::IpTarget {
            target: Some("2001:db8::1".into()),
            ipproto: Some(17),
        })
        .unwrap();
        let assigned_v6 = [IpAddr::V6(client_v6)];

        // Egress permits scoped UDP and RFC 9484 ICMPv6, denies TCP and cross-family proto 1.
        assert!(validate_client_ip_packet(
            &v6_packet(client_v6, allowed_v6, 17, &[0; 8]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));
        assert!(validate_client_ip_packet(
            &v6_packet(client_v6, allowed_v6, 58, &[128, 0, 0, 0, 0, 0, 0, 1]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));
        assert!(!validate_client_ip_packet(
            &v6_packet(client_v6, allowed_v6, 6, &[0; 20]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));
        assert!(!validate_client_ip_packet(
            &v6_packet(client_v6, allowed_v6, 1, &[8, 0, 0, 0, 0, 0, 0, 1]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));

        // Ingress from in-scope peer: UDP + ICMPv6 allowed, TCP denied.
        assert!(validate_tun_ip_packet(
            &v6_packet(allowed_v6, client_v6, 58, &[129, 0, 0, 0, 0, 0, 0, 1]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));
        assert!(!validate_tun_ip_packet(
            &v6_packet(allowed_v6, client_v6, 6, &[0; 20]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http2",
        ));

        // Ingress ICMPv6 Packet Too Big from out-of-scope router quoting in-scope UDP/ICMPv6.
        let mut ptb_udp = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_udp.extend_from_slice(&v6_packet(client_v6, allowed_v6, 17, &[0; 8]));
        assert!(validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_udp),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));
        let mut ptb_icmp = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_icmp.extend_from_slice(&v6_packet(
            client_v6,
            allowed_v6,
            58,
            &[128, 0, 0, 0, 0, 0, 0, 1],
        ));
        assert!(validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_icmp),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));

        // Rejects quoted TCP, out-of-scope quoted dst, wrong quoted src, and non-error ICMPv6.
        let mut ptb_tcp = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_tcp.extend_from_slice(&v6_packet(client_v6, allowed_v6, 6, &[0; 20]));
        assert!(!validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_tcp),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));
        let mut ptb_bad_dst = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_bad_dst.extend_from_slice(&v6_packet(client_v6, blocked_v6, 17, &[0; 8]));
        assert!(!validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_bad_dst),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));
        let mut ptb_bad_src = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_bad_src.extend_from_slice(&v6_packet(router_v6, allowed_v6, 17, &[0; 8]));
        assert!(!validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_bad_src),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));
        assert!(!validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &[128, 0, 0, 0, 0, 0, 0, 1]),
            &assigned_v6,
            &ip_policy,
            &scope_v6,
            1,
            "http3",
        ));

        // IPv4 Frag Needed from out-of-scope router quoting in-scope UDP vs denied target.
        let scope_v4 = ConnectIpScope::from_uri_target(&crate::uri::IpTarget {
            target: Some("198.51.100.1".into()),
            ipproto: Some(17),
        })
        .unwrap();
        let assigned_v4 = [IpAddr::V4(client_v4)];
        let mut frag_needed = vec![3, 4, 0, 0, 0, 0, 5, 0];
        frag_needed.extend_from_slice(&v4_packet(client_v4, allowed_v4, 17, &[0; 8]));
        assert!(validate_tun_ip_packet(
            &v4_packet(router_v4, client_v4, 1, &frag_needed),
            &assigned_v4,
            &ip_policy,
            &scope_v4,
            1,
            "http2",
        ));
        let mut frag_bad = vec![3, 4, 0, 0, 0, 0, 5, 0];
        frag_bad.extend_from_slice(&v4_packet(client_v4, blocked_v4, 17, &[0; 8]));
        assert!(!validate_tun_ip_packet(
            &v4_packet(router_v4, client_v4, 1, &frag_bad),
            &assigned_v4,
            &ip_policy,
            &scope_v4,
            1,
            "http2",
        ));
    }

    #[test]
    fn unscoped_and_scoped_tunnels_enforce_bidirectional_account_ip_policy_with_icmp_exception() {
        use crate::config::IpTargetRestrictionSection;
        use crate::policy::TargetRestrictions;

        let client_v4: std::net::Ipv4Addr = "100.64.0.10".parse().unwrap();
        let allowed_v4: std::net::Ipv4Addr = "192.0.2.10".parse().unwrap();
        let denied_v4: std::net::Ipv4Addr = "192.0.2.64".parse().unwrap();
        let router_v4: std::net::Ipv4Addr = "198.51.100.254".parse().unwrap();

        let client_v6: std::net::Ipv6Addr = "fd00::10".parse().unwrap();
        let allowed_v6: std::net::Ipv6Addr = "2001:db8::10".parse().unwrap();
        let denied_v6: std::net::Ipv6Addr = "2001:db8::bad".parse().unwrap();
        let router_v6: std::net::Ipv6Addr = "2001:db8:dead::fe".parse().unwrap();

        let base_policy =
            TargetPolicy::new(&["192.0.2.0/24".into(), "2001:db8::/32".into()], &[]).unwrap();
        let account_rules = TargetRestrictions::from_ip_section(&IpTargetRestrictionSection {
            allow_targets: Some(vec!["192.0.2.0/25".into(), "2001:db8::/48".into()]),
            deny_targets: vec!["192.0.2.64/32".into(), "2001:db8::bad/128".into()],
        })
        .unwrap();
        let account_policy = base_policy.narrow(&account_rules);

        let unscoped = ConnectIpScope::unscoped();
        let scoped_v4 = ConnectIpScope::from_uri_target(&crate::uri::IpTarget {
            target: Some("192.0.2.0/24".into()),
            ipproto: Some(17),
        })
        .unwrap();

        let assigned = [IpAddr::V4(client_v4), IpAddr::V6(client_v6)];

        for scope in [unscoped, scoped_v4] {
            // Egress checks.
            assert!(validate_client_ip_packet(
                &v4_packet(client_v4, allowed_v4, 17, &[0; 8]),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http2",
            ));
            assert!(!validate_client_ip_packet(
                &v4_packet(client_v4, denied_v4, 17, &[0; 8]),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http3",
            ));

            // Ordinary ingress checks: allowed passes, account-denied (even within scope) fails!
            assert!(validate_tun_ip_packet(
                &v4_packet(allowed_v4, client_v4, 17, &[0; 8]),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http2",
            ));
            assert!(!validate_tun_ip_packet(
                &v4_packet(denied_v4, client_v4, 17, &[0; 8]),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http3",
            ));
            assert!(!validate_tun_ip_packet(
                &v4_packet(denied_v4, client_v4, 1, &[0, 0, 0, 0, 0, 0, 0, 1]),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http2",
            ));

            // ICMPv4 error from policy-denied transit router quoting allowed target succeeds,
            // while quoting account-denied target is rejected.
            let mut frag_ok = vec![3, 4, 0, 0, 0, 0, 5, 0];
            frag_ok.extend_from_slice(&v4_packet(client_v4, allowed_v4, 17, &[0; 8]));
            assert!(validate_tun_ip_packet(
                &v4_packet(router_v4, client_v4, 1, &frag_ok),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http2",
            ));
            let mut frag_denied = vec![3, 4, 0, 0, 0, 0, 5, 0];
            frag_denied.extend_from_slice(&v4_packet(client_v4, denied_v4, 17, &[0; 8]));
            assert!(!validate_tun_ip_packet(
                &v4_packet(router_v4, client_v4, 1, &frag_denied),
                &assigned,
                &account_policy,
                &scope,
                1,
                "http3",
            ));
        }

        // Unscoped IPv6 ingress checks (including quoted ICMPv6).
        assert!(validate_tun_ip_packet(
            &v6_packet(allowed_v6, client_v6, 6, &[0; 20]),
            &assigned,
            &account_policy,
            &unscoped,
            1,
            "http2",
        ));
        assert!(!validate_tun_ip_packet(
            &v6_packet(denied_v6, client_v6, 6, &[0; 20]),
            &assigned,
            &account_policy,
            &unscoped,
            1,
            "http3",
        ));
        let mut ptb_v6_ok = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_v6_ok.extend_from_slice(&v6_packet(client_v6, allowed_v6, 6, &[0; 20]));
        assert!(validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_v6_ok),
            &assigned,
            &account_policy,
            &unscoped,
            1,
            "http2",
        ));
        let mut ptb_v6_bad = vec![2, 0, 0, 0, 0, 0, 5, 0];
        ptb_v6_bad.extend_from_slice(&v6_packet(client_v6, denied_v6, 6, &[0; 20]));
        assert!(!validate_tun_ip_packet(
            &v6_packet(router_v6, client_v6, 58, &ptb_v6_bad),
            &assigned,
            &account_policy,
            &unscoped,
            1,
            "http3",
        ));
    }
}
