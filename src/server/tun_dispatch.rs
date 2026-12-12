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
use crate::capsule::{AssignedAddress, CapsuleFrame, IpAddress, IpAddressRange};
use crate::client_identity::ClientIdentity;
use crate::config::ServerConfig;
use crate::ip_packet;
use crate::policy::TargetPolicy;
use crate::routing::{Http2TunRoute, RouteTarget, RoutingSnapshot, TunnelOwner};
use crate::tun::{self, TunManager, TunRecvBatch};

pub(super) struct ForwardedTunBatch {
    pub(super) packets: std::vec::IntoIter<(TunnelOwner, Bytes)>,
    pub(super) _slots: OwnedSemaphorePermit,
}

#[derive(Default)]
pub(super) struct PendingTunBatch {
    pub(super) packets: Vec<(TunnelOwner, Bytes)>,
    pub(super) slots: Option<OwnedSemaphorePermit>,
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

/// Claim either every pinned address for `identity` or one dynamic address per
/// configured pool family.
pub(super) fn lease_ip_addresses(
    shared: &Shared,
    identity: Option<&ClientIdentity>,
) -> Result<(Vec<IpAddr>, bool), IpLeaseError> {
    if let Some(pinned) = identity.filter(|identity| identity.has_static_addresses()) {
        let addresses =
            claim_static_addresses(shared, pinned).map_err(IpLeaseError::PinnedConflict)?;
        return Ok((addresses, true));
    }
    let addresses = allocate_pool_addresses(shared);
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
    stream_id: u64,
    transport: &'static str,
) -> bool {
    let header = match ip_packet::parse_and_check_egress(packet) {
        Ok(header) => header,
        Err(error) => {
            debug!(stream_id, transport, %error, "invalid IP header in client packet");
            return false;
        }
    };
    if !assigned_addrs.contains(&header.src) {
        debug!(
            stream_id,
            transport,
            source = %header.src,
            "spoofed source address, dropping"
        );
        return false;
    }
    if !ip_policy.is_allowed(header.dst) {
        debug!(
            stream_id,
            transport, "CONNECT-IP destination policy denied packet"
        );
        return false;
    }
    true
}

/// Take every address pinned to `identity`, or none of them.
fn claim_static_addresses(
    shared: &Shared,
    identity: &ClientIdentity,
) -> Result<Vec<IpAddr>, PoolError> {
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut claimed = Vec::new();

    for addr in identity.static_addresses() {
        if let Err(e) = pool.claim(addr, &identity.key) {
            pool.release_all(&claimed);
            return Err(e);
        }
        claimed.push(addr);
    }

    Ok(claimed)
}

/// Take one address per configured family from the dynamic pool.
fn allocate_pool_addresses(shared: &Shared) -> Vec<IpAddr> {
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut addresses = Vec::with_capacity(2);

    if let Ok(v4) = pool.allocate_v4() {
        addresses.push(IpAddr::V4(v4));
    }
    if let Ok(v6) = pool.allocate_v6() {
        addresses.push(IpAddr::V6(v6));
    }

    addresses
}

/// Encode the address and default-route capsules shared by HTTP/2 and HTTP/3
/// CONNECT-IP setup.
pub(super) fn encode_ip_setup_capsules(addresses: &[IpAddr]) -> Vec<u8> {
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
    crate::capsule::encoder::encode(
        &CapsuleFrame::RouteAdvertisement(vec![
            IpAddressRange {
                start: IpAddress::V4(std::net::Ipv4Addr::UNSPECIFIED),
                end: IpAddress::V4(std::net::Ipv4Addr::BROADCAST),
                ip_protocol: 0,
            },
            IpAddressRange {
                start: IpAddress::V6(std::net::Ipv6Addr::UNSPECIFIED),
                end: IpAddress::V6(std::net::Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
                ip_protocol: 0,
            },
        ]),
        &mut capsules,
    );
    capsules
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

/// Create the TUN device if the IP proxy is enabled.
pub(super) fn build_tun(config: &ServerConfig) -> anyhow::Result<Option<TunManager>> {
    if !config.ip_proxy.enabled {
        return Ok(None);
    }

    let (v4_gw, v4_prefix) = if !config.ip_proxy.ipv4_pool.is_empty() {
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

    let (v6_gw, v6_prefix) = if !config.ip_proxy.ipv6_pool.is_empty() {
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
    let Ok(permit) = Arc::clone(&tun_slots[shard]).try_acquire_owned() else {
        on_drop(shard, 1);
        return;
    };
    // Only H3 routes reach this queue. The owning shard still validates
    // that the connection and tunnel are live before handing the frame to QUIC.
    let Ok(header) = crate::datagram::DatagramHeader::new(owner.stream_id) else {
        on_drop(shard, 1);
        return;
    };
    let batch = &mut pending[shard];
    if let Some(slots) = &mut batch.slots {
        slots.merge(permit);
    } else {
        batch.slots = Some(permit);
    }
    batch
        .packets
        .push((owner, Bytes::from(header.encode(packet))));
}

pub(super) fn flush_pending_tun_batches(
    tun_tx: &[WakeSender<ForwardedTunBatch>],
    pending: &mut [PendingTunBatch],
    mut on_drop: impl FnMut(usize, usize),
) {
    for (shard, batch) in pending.iter_mut().enumerate() {
        if let Some(slots) = batch.slots.take() {
            let packets = std::mem::take(&mut batch.packets).into_iter();
            let count = packets.len();
            if tun_tx[shard]
                .try_send(ForwardedTunBatch {
                    packets,
                    _slots: slots,
                })
                .is_err()
            {
                on_drop(shard, count);
            }
        }
    }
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
}
