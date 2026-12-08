// Per-client QUIC + HTTP/3 connection state.

pub(crate) mod datagram_input;
mod error_responses;
pub(crate) mod streams;

pub(crate) use error_responses::PendingErrorResponses;

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::admission::SourceAdmission;
use crate::client_identity::ClientIdentity;
use crate::fxhash::FxHashMap;
use crate::fxhash::FxHashSet;
use crate::metrics::ShardMetrics;

/// Unique connection ID length.
pub(crate) const CONN_ID_LEN: usize = 16;
pub(crate) type ServerConnectionId = [u8; CONN_ID_LEN];
use crate::tunnel::ip::IpTunnel;
use crate::tunnel::resolver::TargetResolver;
use crate::tunnel::tcp::{PendingTcpTunnel, TcpTunnel};
use crate::tunnel::udp::{EarlyUdpBudget, EarlyUdpDatagrams, PendingUdpTunnel, UdpTunnel};

/// Registry keys held by a live connection. Its first CID stays reserved for
/// Initial deduplication after retirement; spare CIDs are released immediately.
pub(crate) struct PublishedCids {
    pub(crate) initial: ServerConnectionId,
    spares: Vec<ServerConnectionId>,
}

impl PublishedCids {
    pub(crate) fn new(initial: ServerConnectionId) -> Self {
        Self {
            initial,
            spares: Vec::new(),
        }
    }

    pub(crate) fn add_spare(&mut self, id: ServerConnectionId) {
        debug_assert!(!self.all().any(|published| *published == id));
        self.spares.push(id);
    }

    pub(crate) fn remove_spare(&mut self, id: &[u8]) {
        self.spares.retain(|published| published != id);
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = &ServerConnectionId> {
        std::iter::once(&self.initial).chain(&self.spares)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlyUdpDatagramResult {
    Buffered,
    CapacityExceeded,
    UnknownTunnel,
}

/// One CONNECT stream waiting for its credentials to be verified.
pub(crate) struct AwaitingAuth {
    pub(crate) client_finished: bool,
    cancelled: Arc<AtomicBool>,
    task: Option<tokio::task::AbortHandle>,
    /// Present only for CONNECT-UDP. TCP request bodies remain in quiche under
    /// stream flow control, while UDP DATAGRAM frames have already left
    /// quiche's bounded receive queue by the time this state sees them.
    early_udp_datagrams: Option<EarlyUdpDatagrams>,
}

impl AwaitingAuth {
    pub(crate) fn new(connect_udp: bool, early_udp_budget: EarlyUdpBudget) -> Self {
        Self {
            client_finished: false,
            cancelled: Arc::new(AtomicBool::new(false)),
            task: None,
            early_udp_datagrams: connect_udp.then(|| EarlyUdpDatagrams::new(early_udp_budget)),
        }
    }

    pub(crate) fn cancellation_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    /// Attach the verification task after it has been admitted to the global
    /// bounded queue.
    pub(crate) fn set_task(&mut self, task: tokio::task::AbortHandle) {
        if let Some(previous) = self.task.replace(task) {
            previous.abort();
        }
    }

    fn buffer_early_udp_datagram(&mut self, payload: &[u8]) -> Option<bool> {
        self.early_udp_datagrams
            .as_mut()
            .map(|datagrams| datagrams.push(payload))
    }

    fn accepts_early_udp_datagrams(&self) -> bool {
        self.early_udp_datagrams.is_some()
    }

    pub(crate) fn take_early_udp_datagrams(&mut self) -> Option<EarlyUdpDatagrams> {
        self.early_udp_datagrams.take()
    }
}

impl Drop for AwaitingAuth {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Serialized packets retained across pacing wakeups with bounded storage.
#[derive(Default)]
pub(crate) struct DeferredSend {
    packets: std::collections::VecDeque<(Vec<u8>, quiche::SendInfo)>,
    spare: Vec<Vec<u8>>,
    bytes: usize,
    spare_bytes: usize,
}

/// Timer resolution driving shard pacing wakeups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacingTimer {
    /// Sub-millisecond kernel timer (`timerfd` or `io_uring` timeout).
    Precise,
    /// Coarse runtime timer wheel (`tokio::time`), subject to ~1ms+ jitter.
    Coarse,
}

const MAX_DEFERRED_PACKETS: usize = 64;
const MAX_DEFERRED_BYTES: usize = 128 * 1024;
/// Keep batching bounded under high-resolution timers. Packets may be released
/// at most this far ahead of quiche's desired time to amortize wakeups.
pub(crate) const PACING_HORIZON: std::time::Duration = std::time::Duration::from_millis(1);

pub(crate) fn within_pacing_horizon(
    now: std::time::Instant,
    release: std::time::Instant,
    horizon: std::time::Duration,
) -> bool {
    release.saturating_duration_since(now) <= horizon
}

impl DeferredSend {
    pub(crate) fn deadline(&self) -> Option<std::time::Instant> {
        self.packets.front().map(|(_, info)| info.at)
    }

    pub(crate) fn len(&self) -> usize {
        self.packets.len()
    }

    pub(crate) fn has_capacity(&self, max_packet_size: usize) -> bool {
        self.packets.len() < MAX_DEFERRED_PACKETS
            && self.bytes.saturating_add(max_packet_size) <= MAX_DEFERRED_BYTES
    }

    pub(crate) fn can_prefetch(&self, horizon: std::time::Duration) -> bool {
        match (self.packets.front(), self.packets.back()) {
            (Some((_, first)), Some((_, last))) => {
                within_pacing_horizon(first.at, last.at, horizon)
            }
            _ => true,
        }
    }

    pub(crate) fn schedule(&mut self, packet: &[u8], info: quiche::SendInfo) {
        debug_assert!(self.has_capacity(packet.len()));
        let mut buffer = self.spare.pop().unwrap_or_default();
        self.spare_bytes -= buffer.capacity();
        // Avoid retaining a large packet buffer for a run of small packets.
        if buffer.capacity() < packet.len()
            || buffer.capacity() > packet.len().saturating_mul(2).max(2048)
        {
            buffer = Vec::with_capacity(packet.len());
        }
        buffer.clear();
        buffer.extend_from_slice(packet);
        self.bytes += packet.len();
        self.packets.push_back((buffer, info));
    }

    pub(crate) fn take_if_due(
        &mut self,
        now: std::time::Instant,
    ) -> Option<(Vec<u8>, quiche::SendInfo)> {
        if self.packets.front()?.1.at > now {
            return None;
        }
        let packet = self.packets.pop_front()?;
        self.bytes -= packet.0.len();
        Some(packet)
    }

    pub(crate) fn recycle(&mut self, mut packet: Vec<u8>) {
        if self.spare.len() < MAX_DEFERRED_PACKETS
            && self.spare_bytes + packet.capacity() <= MAX_DEFERRED_BYTES
        {
            packet.clear();
            self.spare_bytes += packet.capacity();
            self.spare.push(packet);
        }
    }

    pub(crate) fn discard(&mut self) {
        while let Some((packet, _)) = self.packets.pop_front() {
            self.bytes -= packet.len();
            self.recycle(packet);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ServerBufFactory;

const DGRAM_SLAB_BYTES: usize = 64 * 1024;
const MAX_SLAB_DGRAM_BYTES: usize = 4096;

thread_local! {
    static DGRAM_SLAB: RefCell<bytes::BytesMut> =
        RefCell::new(bytes::BytesMut::with_capacity(DGRAM_SLAB_BYTES));
}

impl quiche::BufFactory for ServerBufFactory {
    type Buf = bytes::Bytes;
    type DgramBuf = bytes::Bytes;

    fn buf_from_slice(data: &[u8]) -> Self::Buf {
        bytes::Bytes::copy_from_slice(data)
    }

    fn dgram_buf_from_slice(data: &[u8]) -> Self::DgramBuf {
        if data.len() > MAX_SLAB_DGRAM_BYTES {
            return bytes::Bytes::copy_from_slice(data);
        }
        DGRAM_SLAB.with(|cell| {
            let mut slab = cell.borrow_mut();
            if slab.capacity() < data.len() {
                *slab = bytes::BytesMut::with_capacity(DGRAM_SLAB_BYTES);
            }
            slab.extend_from_slice(data);
            slab.split().freeze()
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeDatagramRoute {
    Drop,
    AbortRequest,
    Udp(usize),
    Ip(usize),
    Pending,
}

pub type ServerQuic = quiche::Connection<ServerBufFactory>;

/// State for a single client connection.
pub struct ClientConnection {
    pub(crate) capsule_streams: FxHashMap<u64, crate::server::capsules::CapsuleStream>,
    pub(crate) capsule_readable: FxHashSet<u64>,
    /// Known capsule streams with bounded local HTTP/3 framing work remaining.
    pub(crate) capsule_read_resumes: FxHashSet<u64>,
    pub(crate) capsule_writable: FxHashSet<u64>,
    pub(crate) finished_capsules: Vec<u64>,
    pub(crate) capsule_send_bytes: usize,
    pub(crate) capsule_send_packets: usize,
    pub(crate) received_capsules: std::collections::VecDeque<bytes::Bytes>,
    pub(crate) received_capsule_bytes: usize,
    pub(crate) resolver: TargetResolver,
    pub quic: ServerQuic,
    /// The peer may have stopped streams since their last cleanup pass.
    pub(crate) peer_packets_received: bool,
    pub h3: Option<quiche::h3::Connection>,
    pub(crate) pending_error_responses: PendingErrorResponses,
    /// Request streams whose initial HEADERS were dispatched, with their Datagram semantics.
    pub(crate) request_datagrams: FxHashMap<u64, bool>,
    pub(crate) streams: streams::Streams,
    /// Bounded to known TCP streams; deferred parsing work after a read budget.
    pub(crate) tcp_read_resumes: FxHashSet<u64>,
    /// Absolute deadline for a Basic connection to authenticate once.
    pub(crate) first_auth_deadline: Option<std::time::Instant>,
    /// One constant-time memory budget shared by every early CONNECT-UDP
    /// queue on this connection. Queue ownership carries the reservation
    /// through authentication and target setup.
    pub(crate) early_udp_budget: EarlyUdpBudget,
    /// Dense index for this connection, used as the `conn_id` in
    /// `TunnelOwner` and to address the connection from background tasks.
    pub index: u64,
    /// The roster entry this connection's TLS client certificate resolved to,
    /// when client-certificate authentication is in use.
    ///
    /// Resolved once at handshake completion: the key cannot change for the
    /// life of the connection, so re-parsing the certificate per request would
    /// be wasted work.
    pub(crate) identity: Option<Arc<ClientIdentity>>,
    /// Bounded packet groups emitted by quiche and held until `SendInfo::at`.
    pub(crate) deferred_send: DeferredSend,
    /// The deadline this connection currently holds in the server's timer
    /// queue, used to tell a live wakeup from one a later deadline superseded.
    pub(crate) scheduled_deadline: Option<std::time::Instant>,
    /// Tracks the currently validated peer in the process-wide source budget
    /// and releases it on drop.
    source_admission: SourceAdmission,
    pub(crate) published_cids: PublishedCids,
    metrics: Arc<ShardMetrics>,
    published_tunnels: [usize; 3],
}

impl ClientConnection {
    pub(crate) fn new(
        quic: ServerQuic,
        index: u64,
        metrics: Arc<ShardMetrics>,
        source_admission: SourceAdmission,
        initial_connection_id: ServerConnectionId,
        resolver: TargetResolver,
    ) -> Self {
        metrics.connection_opened();
        Self {
            resolver,
            capsule_streams: FxHashMap::default(),
            capsule_readable: FxHashSet::default(),
            peer_packets_received: false,
            capsule_read_resumes: FxHashSet::default(),
            capsule_writable: FxHashSet::default(),
            finished_capsules: Vec::new(),
            capsule_send_bytes: 0,
            capsule_send_packets: 0,
            received_capsules: std::collections::VecDeque::new(),
            received_capsule_bytes: 0,
            quic,
            h3: None,
            pending_error_responses: PendingErrorResponses::default(),
            request_datagrams: FxHashMap::default(),
            tcp_read_resumes: FxHashSet::default(),
            streams: streams::Streams::default(),
            first_auth_deadline: None,
            early_udp_budget: EarlyUdpBudget::default(),
            index,
            identity: None,
            deferred_send: DeferredSend::default(),
            scheduled_deadline: None,
            source_admission,
            published_cids: PublishedCids::new(initial_connection_id),
            metrics,
            published_tunnels: [0; 3],
        }
    }

    pub(crate) fn native_input(&self, id: u64) -> datagram_input::Input {
        use datagram_input::Association;
        let association = match self.request_datagrams.get(&id) {
            None => Association::Unknown,
            Some(_) if self.quic.stream_finished(id) => Association::Closed,
            Some(_) if self.pending_error_responses.contains(id) => Association::Ordinary,
            Some(supports) => match self.streams.phase(&id) {
                Some(streams::Phase::Udp | streams::Phase::Ip)
                    if self.capsule_streams.contains_key(&id) =>
                {
                    Association::Active
                }
                Some(
                    streams::Phase::Authorizing
                    | streams::Phase::ConnectingUdp
                    | streams::Phase::AwaitingIpResponse,
                ) if *supports => Association::Pending,
                Some(
                    streams::Phase::Tcp
                    | streams::Phase::ConnectingTcp
                    | streams::Phase::Authorizing,
                ) => Association::Ordinary,
                _ => Association::Closed,
            },
        };
        association.native(association == Association::Active && self.quic.stream_readable(id))
    }

    /// Resolve native DATAGRAM ownership and routing for active UDP/IP tunnels
    /// without repeating the `streams.by_id` lookup in `shard_datagrams`.
    pub(crate) fn resolve_native_datagram(&self, id: u64) -> NativeDatagramRoute {
        if let Some(pos) = self.streams.position_any(&id)
            && matches!(pos.phase, streams::Phase::Udp | streams::Phase::Ip)
        {
            if !self.request_datagrams.contains_key(&id) || self.quic.stream_finished(id) {
                return NativeDatagramRoute::Drop;
            }
            if !self.pending_error_responses.is_empty() && self.pending_error_responses.contains(id)
            {
                return NativeDatagramRoute::AbortRequest;
            }
            if !self.capsule_streams.contains_key(&id) || self.quic.stream_readable(id) {
                return NativeDatagramRoute::Drop;
            }
            return match pos.phase {
                streams::Phase::Udp => NativeDatagramRoute::Udp(pos.index),
                streams::Phase::Ip => NativeDatagramRoute::Ip(pos.index),
                _ => unreachable!(),
            };
        }
        match self.native_input(id) {
            datagram_input::Input::Drop => NativeDatagramRoute::Drop,
            datagram_input::Input::AbortRequest => NativeDatagramRoute::AbortRequest,
            datagram_input::Input::DecodeContext => NativeDatagramRoute::Pending,
        }
    }

    pub(crate) fn source_ip(&self) -> std::net::IpAddr {
        self.source_admission.source()
    }

    /// Transfer this connection's source budget after QUIC validates a new
    /// peer path. A failed transfer leaves the old admission in place.
    pub(crate) fn rebind_source_ip(&mut self, source: std::net::IpAddr) -> bool {
        self.source_admission.try_rebind(source)
    }

    /// Buffer a context-zero DATAGRAM for a CONNECT-UDP stream that exists but
    /// cannot relay yet. This covers both Basic verification and asynchronous
    /// DNS/socket setup without adding storage to the active-tunnel hot path.
    pub(crate) fn buffer_early_udp_datagram(
        &mut self,
        stream_id: u64,
        payload: &[u8],
    ) -> EarlyUdpDatagramResult {
        let pending_setup = self.streams.get::<PendingUdpTunnel>(&stream_id).is_some();
        let pending_auth = self
            .streams
            .get::<AwaitingAuth>(&stream_id)
            .is_some_and(AwaitingAuth::accepts_early_udp_datagrams);
        if !pending_setup && !pending_auth {
            // Keep unknown-stream floods on the same constant-time path they
            // had before early buffering was added. Summing the connection's
            // bounded queues is necessary only for a stream we may retain.
            return EarlyUdpDatagramResult::UnknownTunnel;
        }

        if let Some(tunnel) = self.streams.get_mut::<PendingUdpTunnel>(&stream_id) {
            return if tunnel.buffer_early_datagram(payload) {
                EarlyUdpDatagramResult::Buffered
            } else {
                EarlyUdpDatagramResult::CapacityExceeded
            };
        }

        if let Some(awaiting) = self.streams.get_mut::<AwaitingAuth>(&stream_id)
            && let Some(buffered) = awaiting.buffer_early_udp_datagram(payload)
        {
            return if buffered {
                EarlyUdpDatagramResult::Buffered
            } else {
                EarlyUdpDatagramResult::CapacityExceeded
            };
        }

        EarlyUdpDatagramResult::UnknownTunnel
    }

    pub(crate) fn expire_first_auth(&mut self) -> bool {
        if !self
            .first_auth_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return false;
        }
        self.first_auth_deadline = None;
        self.streams.retain::<AwaitingAuth>(|_, _| false);
        let _ = self.quic.close(false, 0, b"");
        true
    }

    /// The next instant this connection needs the event loop's attention:
    /// buffered framing work, quiche's timer, or a deferred packet's release.
    pub(crate) fn next_deadline(&self) -> Option<std::time::Instant> {
        if (!self.tcp_read_resumes.is_empty() || !self.capsule_read_resumes.is_empty())
            && self.quic.local_error().is_none()
            && !self.quic.is_draining()
            && !self.quic.is_closed()
        {
            return Some(std::time::Instant::now());
        }
        // Preserve quiche's absolute deadline. Reconstructing it from timeout()
        // and a different Instant::now introduces jitter on every drive.
        self.quic
            .timeout_instant()
            .into_iter()
            .chain(self.deferred_send.deadline())
            .chain(self.first_auth_deadline)
            .min()
    }

    /// Total active/connecting tunnels and rejected requests awaiting output.
    /// Pending errors still occupy admission capacity until sent or cancelled.
    pub fn tunnel_count(&self) -> usize {
        self.streams.tunnel_count() + self.pending_error_responses.len()
    }

    /// True once any required initial authentication succeeded, the connection
    /// holds at least one tunnel, and QUIC is not closing/draining/errored.
    pub(crate) fn is_authenticated_active(&self) -> bool {
        self.first_auth_deadline.is_none()
            && self.quic.is_established()
            && self.streams.tunnel_count() > 0
            && self.quic.local_error().is_none()
            && !self.quic.is_draining()
            && !self.quic.is_closed()
    }

    /// Arm Linux `timerfd` for any authenticated active connection with a
    /// pending pacing release so UDP/IP and mixed connections do not suffer
    /// coarse timer-wheel overshoot.
    pub(crate) fn uses_precise_pacing(&self) -> bool {
        self.is_authenticated_active() && self.deferred_send.deadline().is_some()
    }

    /// True when the connection has active or pending UDP/IP datagram tunnels.
    pub(crate) fn has_datagram_tunnels(&self) -> bool {
        !self.streams.rows::<UdpTunnel>().is_empty()
            || !self.streams.rows::<PendingUdpTunnel>().is_empty()
            || !self.streams.rows::<IpTunnel>().is_empty()
            || !self.streams.rows::<std::time::Instant>().is_empty()
    }

    /// Allow multi-packet prefetching across a pacing deadline only when no
    /// interactive UDP/IP tunnel shares the connection, avoiding head-of-line
    /// blocking datagrams behind a prefetched TCP burst.
    pub(crate) fn allows_deferred_prefetch(&self) -> bool {
        !self.has_datagram_tunnels()
    }

    /// Pacing release horizon for this connection under the active timer backend.
    /// Coarse runtime timers use quiche's RTT-scaled horizon (`(rtt / 8).clamp(1ms, 5ms)`)
    /// on authenticated active connections to prevent high-RTT BBRv2 stalling.
    pub(crate) fn pacing_horizon(&self, timer: PacingTimer) -> std::time::Duration {
        match timer {
            PacingTimer::Coarse if self.is_authenticated_active() => {
                self.quic.max_release_into_future()
            }
            _ => PACING_HORIZON,
        }
    }

    /// Publish tunnel gauges once after this connection's event-loop work.
    ///
    /// Several datagrams can be handled between calls; gauges describe the
    /// resulting live state without adding atomics to the per-datagram path.
    pub(crate) fn sync_metrics(&mut self) {
        if !self.metrics.enabled() {
            return;
        }
        let current = [
            self.streams.rows::<TcpTunnel>().len(),
            self.streams.rows::<UdpTunnel>().len(),
            self.streams.rows::<IpTunnel>().len(),
        ];
        self.metrics.update_tunnels(self.published_tunnels, current);
        self.published_tunnels = current;
    }
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.metrics.update_tunnels(self.published_tunnels, [0; 3]);
        self.metrics.connection_closed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    fn send_info(at: Instant) -> quiche::SendInfo {
        quiche::SendInfo {
            from: SocketAddr::from(([127, 0, 0, 1], 4433)),
            to: SocketAddr::from(([127, 0, 0, 1], 9443)),
            at,
        }
    }

    #[test]
    fn deferred_send_waits_for_deadline_and_reuses_storage() {
        let now = Instant::now();
        let mut deferred = DeferredSend::default();
        deferred.schedule(b"first", send_info(now + Duration::from_millis(10)));

        assert_eq!(deferred.deadline(), Some(now + Duration::from_millis(10)));
        assert!(deferred.take_if_due(now).is_none());

        let (packet, _) = deferred
            .take_if_due(now + Duration::from_millis(10))
            .unwrap();
        assert_eq!(packet, b"first");
        deferred.recycle(packet);
        assert_eq!(deferred.deadline(), None);

        deferred.schedule(b"second", send_info(now));
        let (packet, _) = deferred.take_if_due(now).unwrap();
        assert_eq!(packet, b"second");
    }

    #[test]
    fn deferred_send_keeps_packets_outside_the_release_horizon() {
        let now = Instant::now();
        let mut deferred = DeferredSend::default();
        for micros in [10, 510, 1010, 1011] {
            deferred.schedule(&[1], send_info(now + Duration::from_micros(micros)));
        }
        assert!(!deferred.can_prefetch(PACING_HORIZON));
        assert!(deferred.can_prefetch(Duration::from_millis(5)));
        assert_eq!(deferred.deadline(), Some(now + Duration::from_micros(10)));
        let horizon = now + Duration::from_micros(1010);
        for _ in 0..3 {
            let (packet, info) = deferred.take_if_due(horizon).unwrap();
            assert!(info.at <= horizon);
            deferred.recycle(packet);
        }
        assert!(deferred.take_if_due(horizon).is_none());
        assert_eq!(deferred.deadline(), Some(now + Duration::from_micros(1011)));
        deferred.discard();
        assert_eq!(deferred.bytes, 0);
    }

    #[test]
    fn paced_packets_within_one_millisecond_can_share_a_wakeup() {
        let now = std::time::Instant::now();
        let mut deferred = DeferredSend::default();
        deferred.schedule(b"first", send_info(now + Duration::from_millis(1)));
        deferred.schedule(b"second", send_info(now + Duration::from_micros(1200)));
        assert!(
            deferred.can_prefetch(PACING_HORIZON),
            "200us spacing must not end prefetch"
        );
        assert_eq!(deferred.deadline(), Some(now + Duration::from_millis(1)));
        let horizon = now + Duration::from_millis(2);
        assert!(deferred.take_if_due(horizon).is_some());
        assert!(deferred.take_if_due(horizon).is_some());
    }

    #[test]
    fn deferred_send_has_packet_and_byte_bounds() {
        let now = Instant::now();
        let mut deferred = DeferredSend::default();
        for _ in 0..super::MAX_DEFERRED_PACKETS {
            assert!(deferred.has_capacity(1));
            deferred.schedule(&[0], send_info(now));
        }
        assert!(!deferred.has_capacity(1));
        deferred.discard();
        deferred.schedule(&vec![0; super::MAX_DEFERRED_BYTES], send_info(now));
        assert!(!deferred.has_capacity(1));
        deferred.discard();
        assert!(deferred.spare_bytes <= super::MAX_DEFERRED_BYTES);
    }

    #[tokio::test]
    async fn dropping_awaiting_auth_aborts_queued_task() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let slot = Arc::clone(&slots).acquire_owned().await.unwrap();
        let task = tokio::spawn(async move {
            let _slot = slot;
            std::future::pending::<()>().await;
        });
        let mut awaiting = AwaitingAuth::new(false, EarlyUdpBudget::default());
        let cancelled = awaiting.cancellation_flag();
        awaiting.set_task(task.abort_handle());

        drop(awaiting);

        assert!(cancelled.load(Ordering::Acquire));
        let error = task
            .await
            .expect_err("dropping auth state must abort its task");
        assert!(error.is_cancelled());
        assert_eq!(slots.available_permits(), 1);
    }

    #[test]
    fn only_udp_auth_state_accepts_early_datagrams() {
        let mut tcp = AwaitingAuth::new(false, EarlyUdpBudget::default());
        assert_eq!(tcp.buffer_early_udp_datagram(b"ignored"), None);

        let mut udp = AwaitingAuth::new(true, EarlyUdpBudget::default());
        assert_eq!(udp.buffer_early_udp_datagram(b"first"), Some(true));
        let buffered = udp.take_early_udp_datagrams().unwrap();
        assert_eq!(buffered.into_payloads(), vec![b"first".to_vec()]);
    }

    #[test]
    fn within_pacing_horizon_scales_with_timer_horizon() {
        let now = Instant::now();
        let at_3ms = now + Duration::from_millis(3);
        assert!(!within_pacing_horizon(now, at_3ms, PACING_HORIZON));
        assert!(within_pacing_horizon(now, at_3ms, Duration::from_millis(5)));

        let mut deferred = DeferredSend::default();
        deferred.schedule(b"a", send_info(now + Duration::from_millis(1)));
        deferred.schedule(b"b", send_info(now + Duration::from_millis(4)));
        assert!(!deferred.can_prefetch(PACING_HORIZON));
        assert!(deferred.can_prefetch(Duration::from_millis(5)));
    }
}
