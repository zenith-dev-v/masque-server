// CONNECT-UDP tunnel implementation (RFC 9298).
//
// Each tunnel owns a UDP socket connected to the target and relays datagrams
// bidirectionally between the QUIC client and the target.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::debug;
#[cfg(target_os = "linux")]
use tracing::warn;

use crate::account::AccountTunnelGuard;
use crate::auth::BasicAccount;
use crate::metrics::ShardMetrics;
use crate::net::target_udp::{self, TARGET_BATCH_SIZE};
use crate::policy::TargetPolicy;
use crate::uri::UdpTarget;

use super::resolver::TargetResolver;
use super::target::{TargetSetupFailure, resolve_allowed};
use super::udp_bind::{
    BoundUdpConfig, BoundUdpTarget, BoundUdpTunnelState, PreparedHttp3BoundUdp, UdpRequestMode,
    setup_bound_udp_target,
};

/// Early client DATAGRAMs retained while authorization or target setup is in
/// flight. A peer may send its first packet immediately after CONNECT headers,
/// before it has received the successful response, so dropping these packets
/// makes an otherwise valid CONNECT-UDP tunnel look dead.
///
/// The bounds are deliberately small and local to one stream. Basic-auth
/// requests can enter this state before their password has been verified, so
/// this storage must never scale with an attacker-controlled datagram burst.
const MAX_EARLY_DATAGRAMS_PER_TUNNEL: usize = 8;
const MAX_EARLY_DATAGRAM_BYTES_PER_TUNNEL: usize = 64 * 1024;
const MAX_EARLY_DATAGRAM_BYTES_PER_CONNECTION: usize = 64 * 1024;

/// RFC 9298 recommends at least two minutes before expiring an idle UDP
/// mapping. Setup, connection, and post-FIN drain deadlines are independent.
pub(crate) fn udp_idle_timeout(timeout: Duration) -> Duration {
    timeout.max(Duration::from_secs(120))
}

/// Shared allocation budget for every early-DATAGRAM queue on one QUIC
/// connection. Keeping the counter beside the retained bytes makes stream
/// reset, authentication failure, and connection teardown release capacity
/// automatically without scanning all pending tunnels.
#[derive(Clone, Default)]
pub(crate) struct EarlyUdpBudget {
    bytes: Arc<AtomicUsize>,
}

impl EarlyUdpBudget {
    fn try_reserve(&self, bytes: usize) -> bool {
        self.bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                super::budget::reserve(current, bytes, MAX_EARLY_DATAGRAM_BYTES_PER_CONNECTION)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let previous = self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        debug_assert!(previous >= bytes, "early UDP budget underflow");
    }
}

pub(crate) struct EarlyUdpDatagrams {
    payloads: Vec<Vec<u8>>,
    bytes: usize,
    budget: EarlyUdpBudget,
}

impl EarlyUdpDatagrams {
    pub(crate) fn new(budget: EarlyUdpBudget) -> Self {
        Self {
            payloads: Vec::new(),
            bytes: 0,
            budget,
        }
    }

    /// Retain one payload if both this stream and its connection still have
    /// capacity. The shared budget makes this O(1), including when a client
    /// has many CONNECT requests in flight.
    pub(crate) fn push(&mut self, payload: &[u8]) -> bool {
        if self.payloads.len() >= MAX_EARLY_DATAGRAMS_PER_TUNNEL
            || self.bytes.saturating_add(payload.len()) > MAX_EARLY_DATAGRAM_BYTES_PER_TUNNEL
            || !self.budget.try_reserve(payload.len())
        {
            return false;
        }

        self.payloads.push(payload.to_vec());
        self.bytes += payload.len();
        true
    }

    pub(crate) fn len(&self) -> usize {
        self.payloads.len()
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn into_payloads(mut self) -> Vec<Vec<u8>> {
        self.release_budget();
        std::mem::take(&mut self.payloads)
    }

    fn release_budget(&mut self) {
        self.budget.release(self.bytes);
        self.bytes = 0;
    }
}

impl Default for EarlyUdpDatagrams {
    fn default() -> Self {
        Self::new(EarlyUdpBudget::default())
    }
}

impl Drop for EarlyUdpDatagrams {
    fn drop(&mut self) {
        self.release_budget();
    }
}

/// A connected target socket prepared off the HTTP/3 event loop.
pub(crate) struct ConnectedUdpTarget {
    target_addr: SocketAddr,
    send_socket: std::net::UdpSocket,
    udp_gso: bool,
}

/// Descriptors and offload state retained by the HTTP/2 CONNECT-UDP loop.
pub(crate) struct Http2UdpTarget {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) send_socket: std::net::UdpSocket,
    pub(crate) socket: UdpSocket,
    pub(crate) target_addr: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) udp_gso: bool,
}

/// Descriptors and offload state retained by the Tokio HTTP/3 CONNECT-UDP loop.
pub(crate) struct Http3TokioUdpTarget {
    pub(crate) send_socket: std::net::UdpSocket,
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) target_addr: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) udp_gso: bool,
}

/// Result of preparing a single-target or bound UDP tunnel.
pub(crate) enum PreparedUdpSetup {
    Connected(ConnectedUdpTarget),
    Bound(BoundUdpTarget),
}

/// Target UDP socket descriptors prepared before sending HTTP `200`.
pub(crate) enum PreparedHttp3Udp {
    Tokio(Http3TokioUdpTarget),
    #[cfg(target_os = "linux")]
    Uring(ConnectedUdpTarget),
    Bound(PreparedHttp3BoundUdp),
}

impl ConnectedUdpTarget {
    /// Retain the Tokio receiver together with the synchronous descriptor used
    /// for batched sends on Linux.
    pub(crate) fn into_http2(self) -> std::io::Result<Http2UdpTarget> {
        let recv_socket = self.send_socket.try_clone()?;
        recv_socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(recv_socket)?;
        Ok(Http2UdpTarget {
            send_socket: self.send_socket,
            socket,
            target_addr: self.target_addr,
            udp_gso: self.udp_gso,
        })
    }

    /// Split out every descriptor and the negotiated offload state HTTP/3
    /// needs when it installs a Tokio-backed tunnel.
    pub(crate) fn into_http3(self) -> std::io::Result<Http3TokioUdpTarget> {
        let recv_socket = self.send_socket.try_clone()?;
        recv_socket.set_nonblocking(true)?;
        Ok(Http3TokioUdpTarget {
            send_socket: self.send_socket,
            socket: Arc::new(UdpSocket::from_std(recv_socket)?),
            target_addr: self.target_addr,
            udp_gso: self.udp_gso,
        })
    }

    /// Hand over the connected UDP descriptor directly to `ShardUring` without
    /// duplicating or registering it with Tokio's reactor.
    #[cfg(target_os = "linux")]
    pub(crate) fn into_http3_uring(self) -> (std::net::UdpSocket, SocketAddr, bool) {
        (self.send_socket, self.target_addr, self.udp_gso)
    }
}

#[cfg(test)]
pub(crate) fn connect_udp_target_for_test(
    send_socket: std::net::UdpSocket,
    target_addr: SocketAddr,
) -> ConnectedUdpTarget {
    ConnectedUdpTarget {
        target_addr,
        send_socket,
        udp_gso: false,
    }
}

/// Completion sent from an asynchronous HTTP/3 UDP setup task to its shard.
pub(crate) struct UdpSetupResult {
    pub(crate) connection_index: u64,
    pub(crate) stream_id: u64,
    pub(crate) result: Result<PreparedUdpSetup, TargetSetupFailure>,
}

/// A CONNECT-UDP stream whose one-shot resolution/socket setup is in flight.
pub(crate) struct PendingUdpTunnel {
    header: crate::datagram::DatagramHeader,
    bound_wildcard: bool,
    started_at: Instant,
    setup_task: Option<JoinHandle<()>>,
    early_datagrams: EarlyUdpDatagrams,
    pub(crate) prepared: Option<PreparedHttp3Udp>,
    pub(crate) basic_account: Option<Arc<BasicAccount>>,
    pub(crate) account_guard: Option<AccountTunnelGuard>,
}

impl PendingUdpTunnel {
    pub(crate) fn new(
        header: crate::datagram::DatagramHeader,
        early_udp_budget: EarlyUdpBudget,
    ) -> Self {
        Self {
            header,
            bound_wildcard: false,
            started_at: Instant::now(),
            setup_task: None,
            early_datagrams: EarlyUdpDatagrams::new(early_udp_budget),
            prepared: None,
            basic_account: None,
            account_guard: None,
        }
    }

    pub(crate) fn with_early_datagrams(
        header: crate::datagram::DatagramHeader,
        early_datagrams: EarlyUdpDatagrams,
    ) -> Self {
        Self {
            header,
            bound_wildcard: false,
            started_at: Instant::now(),
            setup_task: None,
            early_datagrams,
            prepared: None,
            basic_account: None,
            account_guard: None,
        }
    }

    pub(crate) fn set_bound_wildcard(&mut self, bound_wildcard: bool) {
        self.bound_wildcard = bound_wildcard;
    }

    pub(crate) fn is_bound_wildcard(&self) -> bool {
        self.bound_wildcard
    }

    pub(crate) fn start_setup(&mut self, task: JoinHandle<()>) {
        debug_assert!(self.setup_task.is_none());
        self.setup_task = Some(task);
    }

    pub(crate) fn header(&self) -> crate::datagram::DatagramHeader {
        self.header
    }

    pub(crate) fn buffer_early_datagram(&mut self, payload: &[u8]) -> bool {
        self.early_datagrams.push(payload)
    }

    pub(crate) fn take_early_datagrams(&mut self) -> EarlyUdpDatagrams {
        std::mem::take(&mut self.early_datagrams)
    }

    pub(crate) fn is_idle_at(&self, now: Instant, timeout: Duration) -> bool {
        now.saturating_duration_since(self.started_at) > timeout
    }
}

impl Drop for PendingUdpTunnel {
    fn drop(&mut self) {
        if let Some(task) = self.setup_task.take() {
            task.abort();
        }
    }
}

/// Resolve and connect one UDP target under a single deadline. Both HTTP/2 and
/// HTTP/3 call this function, so policy always evaluates the same address
/// snapshot the socket subsequently uses.
pub(crate) async fn connect_udp_target(
    target: UdpTarget,
    policy: &TargetPolicy,
    timeout: Duration,
    enable_udp_gso: bool,
    max_datagram_size: usize,
    resolver: &TargetResolver,
) -> Result<ConnectedUdpTarget, TargetSetupFailure> {
    let deadline = tokio::time::Instant::now() + timeout;
    let resolved = resolve_allowed(&target.host, target.port, policy, deadline, resolver).await?;
    let mut last_error = None;

    for target_addr in resolved.into_addresses() {
        match open_connected_udp(target_addr, enable_udp_gso, max_datagram_size) {
            Ok(socket) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }

    Err(TargetSetupFailure::connect(
        "UDP",
        last_error.expect("resolved target contains at least one address"),
    ))
}

fn open_connected_udp(
    target_addr: SocketAddr,
    enable_udp_gso: bool,
    max_datagram_size: usize,
) -> std::io::Result<ConnectedUdpTarget> {
    // Mapped addresses use IPv4 PMTU policy even when DNS returned an
    // IPv6 SocketAddr. Keep native IPv6 scope IDs intact.
    let target_addr = match target_addr {
        SocketAddr::V6(addr) => addr
            .ip()
            .to_ipv4_mapped()
            .map_or(target_addr, |ip| SocketAddr::from((ip, addr.port()))),
        SocketAddr::V4(_) => target_addr,
    };
    let bind_addr: SocketAddr = if target_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let send_socket = std::net::UdpSocket::bind(bind_addr)?;
    target_udp::prevent_fragmentation(&send_socket, target_addr.is_ipv4())?;
    send_socket.connect(target_addr)?;
    send_socket.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    let udp_gso = if enable_udp_gso {
        use std::os::fd::AsRawFd as _;
        target_udp::detect_udp_gso(send_socket.as_raw_fd(), max_datagram_size)
    } else {
        false
    };
    #[cfg(not(target_os = "linux"))]
    let udp_gso = {
        let _ = (enable_udp_gso, max_datagram_size);
        false
    };

    Ok(ConnectedUdpTarget {
        target_addr,
        send_socket,
        udp_gso,
    })
}

/// Start HTTP/3 UDP target setup without blocking its shard.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_udp_setup(
    connection_index: u64,
    stream_id: u64,
    mode: UdpRequestMode,
    bind_config: BoundUdpConfig,
    policy: TargetPolicy,
    timeout: Duration,
    enable_udp_gso: bool,
    max_datagram_size: usize,
    result_tx: crate::server::WakeSender<UdpSetupResult>,
    resolver: TargetResolver,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let result = match &mode {
            UdpRequestMode::Connected(target) => connect_udp_target(
                target.clone(),
                &policy,
                timeout,
                enable_udp_gso,
                max_datagram_size,
                &resolver,
            )
            .await
            .map(PreparedUdpSetup::Connected),
            UdpRequestMode::BoundWildcard | UdpRequestMode::BoundTarget(_) => {
                setup_bound_udp_target(&mode, &policy, &bind_config, timeout, &resolver)
                    .await
                    .map(PreparedUdpSetup::Bound)
            }
        };
        let _ = result_tx
            .send(UdpSetupResult {
                connection_index,
                stream_id,
                result,
            })
            .await;
    })
}

/// State for a single CONNECT-UDP tunnel.
pub struct UdpTunnel {
    /// The HTTP/3 stream ID this tunnel is bound to.
    pub stream_id: u64,
    /// Tokio socket used by the background target-response receiver (when not `io_uring`-driven).
    pub socket: Option<Arc<UdpSocket>>,
    /// A duplicate descriptor used for immediate nonblocking sends (and Linux `io_uring` I/O).
    ///
    /// `tokio::net::UdpSocket::try_send()` is readiness-gated and can return
    /// `WouldBlock` without issuing a syscall immediately after registration.
    /// Keeping a standard-library duplicate avoids dropping the first client
    /// datagram while Tokio is still observing the socket's writable state.
    send_socket: Option<Arc<std::net::UdpSocket>>,
    /// State for `CONNECT-UDP Bind` tunnels (`None` for connected RFC 9298 tunnels).
    pub(crate) bound: Option<Box<BoundUdpTunnelState>>,
    /// Resolved target address.
    pub target_addr: SocketAddr,
    /// Timestamp of last datagram relayed (either direction).
    pub last_activity: Instant,
    /// Background task that waits for target responses and wakes the server.
    pub(crate) recv_task: Option<JoinHandle<()>>,
    /// Releases `ShardUring` multishot receive state when this tunnel drops.
    #[cfg(target_os = "linux")]
    _uring_recv_cancel: Option<crate::net::quic_uring::TargetRecvCancelGuard>,
    /// Client datagrams staged for one batched write to the target.
    ///
    /// A client burst arrives as several datagrams in one event-loop round;
    /// staging them turns what was a syscall per datagram into one per burst.
    send_stage: Vec<Bytes>,
    pub(crate) in_flush_list: bool,
    /// Whether target-side UDP segmentation offload is active on Linux.
    #[cfg(target_os = "linux")]
    udp_gso: bool,
    pub(crate) basic_account: Option<Arc<BasicAccount>>,
    pub(crate) account_guard: Option<AccountTunnelGuard>,
}

impl UdpTunnel {
    /// Create a new UDP tunnel by binding a local socket and connecting it to
    /// the target.
    pub async fn new(stream_id: u64, target_addr: SocketAddr) -> std::io::Result<Self> {
        let prepared = open_connected_udp(target_addr, false, 0)?;
        let Http3TokioUdpTarget {
            send_socket,
            socket,
            target_addr,
            ..
        } = prepared.into_http3()?;

        debug!(
            stream_id,
            local = %socket.local_addr().unwrap(),
            target = %target_addr,
            "UDP tunnel created"
        );

        Ok(Self {
            stream_id,
            socket: Some(socket),
            send_socket: Some(Arc::new(send_socket)),
            bound: None,
            target_addr,
            last_activity: Instant::now(),
            recv_task: None,
            #[cfg(target_os = "linux")]
            _uring_recv_cancel: None,
            send_stage: Vec::new(),
            in_flush_list: false,
            #[cfg(target_os = "linux")]
            udp_gso: false,
            basic_account: None,
            account_guard: None,
        })
    }

    pub(crate) fn from_socket(
        stream_id: u64,
        target_addr: SocketAddr,
        send_socket: std::net::UdpSocket,
        socket: Arc<UdpSocket>,
        recv_task: JoinHandle<()>,
        udp_gso: bool,
    ) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = udp_gso;

        Self {
            stream_id,
            socket: Some(socket),
            send_socket: Some(Arc::new(send_socket)),
            bound: None,
            target_addr,
            last_activity: Instant::now(),
            recv_task: Some(recv_task),
            #[cfg(target_os = "linux")]
            _uring_recv_cancel: None,
            send_stage: Vec::new(),
            in_flush_list: false,
            #[cfg(target_os = "linux")]
            udp_gso,
            basic_account: None,
            account_guard: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_uring_socket(
        stream_id: u64,
        target_addr: SocketAddr,
        send_socket: Arc<std::net::UdpSocket>,
        udp_gso: bool,
        cancel_guard: crate::net::quic_uring::TargetRecvCancelGuard,
    ) -> Self {
        Self {
            stream_id,
            socket: None,
            send_socket: Some(send_socket),
            bound: None,
            target_addr,
            last_activity: Instant::now(),
            recv_task: None,
            _uring_recv_cancel: Some(cancel_guard),
            send_stage: Vec::new(),
            in_flush_list: false,
            udp_gso,
            basic_account: None,
            account_guard: None,
        }
    }

    pub(crate) fn from_bound(stream_id: u64, bound: BoundUdpTunnelState) -> Self {
        let target_addr = bound
            .contexts
            .initial_context_zero()
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Self {
            stream_id,
            socket: None,
            send_socket: None,
            bound: Some(Box::new(bound)),
            target_addr,
            last_activity: Instant::now(),
            recv_task: None,
            #[cfg(target_os = "linux")]
            _uring_recv_cancel: None,
            send_stage: Vec::new(),
            in_flush_list: false,
            #[cfg(target_os = "linux")]
            udp_gso: false,
            basic_account: None,
            account_guard: None,
        }
    }

    #[inline]
    pub(crate) fn is_bound(&self) -> bool {
        self.bound.is_some()
    }

    /// Forward a payload from the client to the target.
    pub async fn send_to_target(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let Some(socket) = &self.socket else {
            return self.try_send_to_target(payload);
        };
        socket.send(payload).await?;
        self.last_activity = Instant::now();
        Ok(())
    }

    /// Forward a payload immediately without depending on Tokio's cached
    /// writable readiness for this newly registered socket.
    pub fn try_send_to_target(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let send_socket = self
            .send_socket
            .as_ref()
            .expect("connected UDP tunnel send socket");
        let sent = send_socket.send(payload)?;
        if sent != payload.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "partial UDP datagram send",
            ));
        }
        self.last_activity = Instant::now();
        Ok(())
    }

    /// Stage a client payload for the next batched write.
    ///
    /// Returns true when the batch is full and the caller should flush.
    pub fn stage_to_target(&mut self, payload: impl Into<Bytes>) -> bool {
        if self.send_stage.capacity() == 0 {
            self.send_stage.reserve(TARGET_BATCH_SIZE);
        }
        self.send_stage.push(payload.into());
        self.send_stage.len() >= TARGET_BATCH_SIZE
    }

    pub fn has_staged(&self) -> bool {
        !self.send_stage.is_empty()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_socket_arc(&self) -> &Arc<std::net::UdpSocket> {
        self.send_socket
            .as_ref()
            .expect("connected UDP tunnel send socket")
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn udp_gso_enabled(&self) -> bool {
        self.udp_gso
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn disable_udp_gso(&mut self) {
        if self.udp_gso {
            self.udp_gso = false;
            warn!(
                stream_id = self.stream_id,
                "target UDP GSO unavailable under io_uring, falling back to individual datagrams"
            );
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn take_staged_into(&mut self, now: Instant, dst: &mut Vec<Bytes>) {
        self.last_activity = now;
        dst.clear();
        dst.append(&mut self.send_stage);
    }

    /// Write every staged datagram, in one syscall where the platform allows.
    ///
    /// A datagram the socket refuses is dropped rather than retried: UDP has no
    /// delivery guarantee and the client will retransmit if it cares.
    pub fn flush_to_target(&mut self) -> std::io::Result<()> {
        self.flush_counting_oversize(Instant::now(), &mut 0)
    }

    pub(crate) fn flush_to_target_with_metrics(
        &mut self,
        metrics: &ShardMetrics,
    ) -> std::io::Result<()> {
        self.flush_to_target_with_metrics_at(metrics, Instant::now())
    }

    pub(crate) fn flush_to_target_with_metrics_at(
        &mut self,
        metrics: &ShardMetrics,
        now: Instant,
    ) -> std::io::Result<()> {
        let mut oversize = 0;
        let result = self.flush_counting_oversize(now, &mut oversize);
        metrics.record_udp_target_send_oversize(oversize);
        result
    }

    fn flush_counting_oversize(
        &mut self,
        now: Instant,
        oversize: &mut usize,
    ) -> std::io::Result<()> {
        if self.send_stage.is_empty() {
            return Ok(());
        }
        self.last_activity = now;

        let result = self.send_staged_datagrams(oversize);
        self.send_stage.clear();
        result
    }

    fn send_staged_datagrams(&mut self, oversize: &mut usize) -> std::io::Result<()> {
        let send_socket = self
            .send_socket
            .as_ref()
            .expect("connected UDP tunnel send socket");
        let mut pending = self.send_stage.as_slice();
        while !pending.is_empty() {
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd as _;

                match target_udp::send_mmsg(send_socket.as_raw_fd(), pending, self.udp_gso) {
                    Ok(sent) => {
                        pending = &pending[sent..];
                        if pending.is_empty() {
                            break;
                        }
                        // sendmmsg reports the prefix but hides the first error.
                        // Inspect that packet individually before the next batch.
                    }
                    Err(error) if self.udp_gso && target_udp::is_udp_gso_error(&error) => {
                        self.udp_gso = false;
                        warn!(
                            stream_id = self.stream_id,
                            %error,
                            "target UDP GSO unavailable, falling back to sendmmsg"
                        );
                        continue;
                    }
                    Err(error) if target_udp::is_message_too_large(&error) => {
                        *oversize += 1;
                        pending = &pending[1..];
                        continue;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error),
                }
            }

            match send_socket.send(&pending[0]) {
                Ok(_) => {}
                Err(error) if target_udp::is_message_too_large(&error) => *oversize += 1,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
            pending = &pending[1..];
        }
        Ok(())
    }

    /// Wait for a packet from the target.
    pub async fn recv_from_target(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let socket = self.socket.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "io_uring target socket does not expose Tokio receiver",
            )
        })?;
        let n = socket.recv(buf).await?;
        self.last_activity = Instant::now();
        Ok(n)
    }

    /// Check whether the tunnel has been idle longer than `timeout`.
    pub fn is_idle(&self, timeout: std::time::Duration) -> bool {
        self.is_idle_at(Instant::now(), timeout)
    }

    pub(crate) fn is_idle_at(&self, now: Instant, timeout: std::time::Duration) -> bool {
        now.saturating_duration_since(self.last_activity) > timeout
    }

    /// Get the quarter stream ID for datagram framing.
    pub fn quarter_stream_id(&self) -> u64 {
        self.stream_id / 4
    }
}

impl Drop for UdpTunnel {
    fn drop(&mut self) {
        if let Some(task) = self.recv_task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[tokio::test]
    async fn mapped_ipv4_uses_an_ipv4_target_socket() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let mapped = SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            target_addr.port(),
        ));
        let prepared = open_connected_udp(mapped, false, 0).unwrap();
        assert_eq!(prepared.target_addr, target_addr);
        assert!(prepared.send_socket.local_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn oversized_target_send_preserves_other_datagrams_in_the_batch() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut tunnel = UdpTunnel::new(0, target.local_addr().unwrap())
            .await
            .unwrap();
        // IPv4 allows at most 65,507 UDP payload bytes even on a jumbo route.
        tunnel.stage_to_target(Bytes::from_static(b"before"));
        tunnel.stage_to_target(Bytes::from(vec![0; 65_508]));
        tunnel.stage_to_target(Bytes::from_static(b"after"));
        let mut oversize = 0;
        tunnel
            .flush_counting_oversize(Instant::now(), &mut oversize)
            .unwrap();
        assert_eq!(oversize, 1);

        let mut recv = [0; 64];
        for expected in [b"before".as_slice(), b"after".as_slice()] {
            let length = tokio::time::timeout(Duration::from_secs(2), target.recv(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&recv[..length], expected);
        }
    }

    fn loopback_policy() -> TargetPolicy {
        TargetPolicy::new(&["127.0.0.0/8".into()], &[]).unwrap()
    }

    #[tokio::test]
    async fn shared_target_setup_connects_the_checked_address() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let prepared = connect_udp_target(
            UdpTarget {
                host: target_addr.ip().to_string(),
                port: target_addr.port(),
            },
            &loopback_policy(),
            Duration::from_secs(1),
            false,
            1350,
            &super::super::resolver::ResolverBudget::default().connection(),
        )
        .await
        .unwrap();
        let prepared_target = prepared.into_http2().unwrap();
        let socket = prepared_target.socket;
        assert_eq!(prepared_target.target_addr, target_addr);

        socket.send(b"checked snapshot").await.unwrap();
        let mut received = [0_u8; 64];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), target.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&received[..len], b"checked snapshot");
    }

    #[tokio::test]
    async fn dropping_pending_udp_setup_cancels_its_task() {
        struct Dropped(Arc<AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let task_dropped = Arc::clone(&dropped);
        let task = tokio::spawn(async move {
            let _drop = Dropped(task_dropped);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;

        let mut pending = PendingUdpTunnel::new(
            crate::datagram::DatagramHeader::new(0).unwrap(),
            EarlyUdpBudget::default(),
        );
        pending.start_setup(task);
        drop(pending);
        tokio::task::yield_now().await;

        assert!(dropped.load(Ordering::Acquire));
    }

    #[test]
    fn early_udp_datagrams_are_bounded_and_keep_order() {
        let mut datagrams = EarlyUdpDatagrams::default();
        for value in 0..MAX_EARLY_DATAGRAMS_PER_TUNNEL {
            assert!(datagrams.push(&[value as u8]));
        }
        assert!(!datagrams.push(b"too many"));
        assert_eq!(datagrams.len(), MAX_EARLY_DATAGRAMS_PER_TUNNEL);
        assert_eq!(datagrams.bytes(), MAX_EARLY_DATAGRAMS_PER_TUNNEL);
        assert_eq!(
            datagrams.into_payloads(),
            (0..MAX_EARLY_DATAGRAMS_PER_TUNNEL)
                .map(|value| vec![value as u8])
                .collect::<Vec<_>>()
        );

        let mut bytes = EarlyUdpDatagrams::default();
        assert!(!bytes.push(&vec![0; MAX_EARLY_DATAGRAM_BYTES_PER_TUNNEL + 1]));
        assert_eq!(bytes.len(), 0);
    }

    #[test]
    fn early_udp_budget_is_shared_and_released_on_drop() {
        let budget = EarlyUdpBudget::default();
        let mut first = EarlyUdpDatagrams::new(budget.clone());
        let mut second = EarlyUdpDatagrams::new(budget);

        assert!(first.push(&vec![0; 40 * 1024]));
        assert!(!second.push(&vec![0; 32 * 1024]));
        drop(first);
        assert!(second.push(&vec![0; 32 * 1024]));
    }

    #[test]
    fn dst_early_udp_budget_multi_stream_conservation_64_seeds() {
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

        let sizes = [0usize, 1, 64, 1200, 4096, 8192];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x6c4a_1e9d_5b0f_8237);
            let budget = EarlyUdpBudget::default();
            let mut slots: Vec<Option<EarlyUdpDatagrams>> = (0..16).map(|_| None).collect();
            let mut oracle: Vec<Option<Vec<Vec<u8>>>> = (0..16).map(|_| None).collect();
            let mut total_bytes = 0usize;

            for step in 0usize..300 {
                let idx = rng.next_u64() as usize % 16;
                match rng.next_u64() % 5 {
                    0 => {
                        if slots[idx].is_none() {
                            slots[idx] = Some(EarlyUdpDatagrams::new(budget.clone()));
                            oracle[idx] = Some(Vec::new());
                        }
                    }
                    1 | 2 => {
                        if let (Some(slot), Some(exp)) = (&mut slots[idx], &mut oracle[idx]) {
                            let size = sizes[rng.next_u64() as usize % sizes.len()];
                            let payload: Vec<u8> = (0..size)
                                .map(|i| ((seed as usize + step + i) & 0xff) as u8)
                                .collect();
                            let slot_bytes: usize = exp.iter().map(Vec::len).sum();
                            let should_accept = exp.len() < MAX_EARLY_DATAGRAMS_PER_TUNNEL
                                && slot_bytes + size <= MAX_EARLY_DATAGRAM_BYTES_PER_TUNNEL
                                && total_bytes + size <= MAX_EARLY_DATAGRAM_BYTES_PER_CONNECTION;
                            let accepted = slot.push(&payload);
                            assert_eq!(accepted, should_accept, "seed={seed} step={step}");
                            if accepted {
                                exp.push(payload);
                                total_bytes += size;
                            }
                            assert_eq!(slot.len(), exp.len());
                            assert_eq!(slot.bytes(), exp.iter().map(Vec::len).sum::<usize>());
                            assert!(slot.len() <= MAX_EARLY_DATAGRAMS_PER_TUNNEL);
                            assert!(slot.bytes() <= MAX_EARLY_DATAGRAM_BYTES_PER_TUNNEL);
                        }
                    }
                    3 => {
                        if let (Some(slot), Some(exp)) = (slots[idx].take(), oracle[idx].take()) {
                            let drained_bytes: usize = exp.iter().map(Vec::len).sum();
                            let actual = slot.into_payloads();
                            assert_eq!(actual, exp, "seed={seed} step={step}");
                            total_bytes -= drained_bytes;
                        }
                    }
                    _ => {
                        if let (Some(slot), Some(exp)) = (slots[idx].take(), oracle[idx].take()) {
                            let dropped_bytes: usize = exp.iter().map(Vec::len).sum();
                            drop(slot);
                            total_bytes -= dropped_bytes;
                        }
                    }
                }
                assert_eq!(
                    budget.bytes.load(Ordering::Relaxed),
                    total_bytes,
                    "seed={seed} step={step}"
                );
                assert!(total_bytes <= MAX_EARLY_DATAGRAM_BYTES_PER_CONNECTION);
            }

            slots.clear();
            assert_eq!(budget.bytes.load(Ordering::Relaxed), 0, "seed={seed}");
        }
    }

    #[tokio::test]
    async fn immediate_nonblocking_send_reaches_target() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let mut tunnel = UdpTunnel::new(0, target_addr).await.unwrap();

        tunnel.try_send_to_target(b"first datagram").unwrap();

        let mut received = [0_u8; 64];
        let len = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            target.recv(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received[..len], b"first datagram");
    }
}
