//! High-RTT (150 ms) BBRv2 pacing and outbound batching regressions over loopback.
//!
//! Runs in its own integration test binary and serializes individual WAN runs
//! so virtualized macOS and Linux ASan CI runners do not distort pacing timers
//! or BBRv2 bandwidth estimation via cross-test thread contention.

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boring::pkey::{PKey, Private};
use boring::x509::X509;
use masque::config::ServerConfig;
use masque::datagram::DatagramHeader;
use masque::server::{Server, ServerRuntimeHandle};
use quiche::h3::NameValue as _;

#[path = "support/mod.rs"]
mod support;

const MAX_DATAGRAM_SIZE: usize = 1350;
const ONE_WAY_DELAY: Duration = Duration::from_millis(75);
const RELAY_COALESCE_TOLERANCE: Duration = Duration::from_micros(500);
const DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const LOOPBACK_BATCH_BYTES: usize = 4 * 1024 * 1024;
const STREAM_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
const CONN_WINDOW_BYTES: u64 = 24 * 1024 * 1024;

// Baseline from ServerConfig::default(): initial cwnd = 32 packets * 1350 B at 150 ms RTT.
const INITIAL_CWND_BYTES: u64 = 32 * MAX_DATAGRAM_SIZE as u64;
const INITIAL_1RTT_BYTES_PER_SEC: u64 = INITIAL_CWND_BYTES * 1_000 / 150;
// A connection that genuinely ramped under 150 ms BBRv2 Startup expands well
// beyond initial cwnd and initial 1-RTT delivery rate without stalling.
const MIN_RAMPED_CWND_BYTES: u64 = 4 * INITIAL_CWND_BYTES;
const MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC: u64 = 3 * INITIAL_1RTT_BYTES_PER_SEC;
const MIN_SUSTAINED_THROUGHPUT_MBPS: f64 = 5.0;
const MAX_ALLOWED_STALL_GAP: Duration = Duration::from_secs(5);

static WAN_TEST_LOCK: Mutex<()> = Mutex::new(());

fn ephemeral_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn write_pem(
    dir: &std::path::Path,
    stem: &str,
    key: &PKey<Private>,
    cert: &X509,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert_path = dir.join(format!("{stem}.crt"));
    let key_path = dir.join(format!("{stem}.key"));
    std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
    std::fs::write(
        &key_path,
        key.ec_key().unwrap().private_key_to_pem().unwrap(),
    )
    .unwrap();
    (cert_path, key_path)
}

#[must_use]
struct RunningServer {
    addrs: Vec<SocketAddr>,
    runtime: ServerRuntimeHandle,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningServer {
    fn addr(&self) -> SocketAddr {
        self.addrs[0]
    }

    fn runtime(&self) -> &ServerRuntimeHandle {
        &self.runtime
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn scrape_metrics(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn metric_total(rendered: &str, name: &str) -> u64 {
    rendered
        .lines()
        .filter(|line| line.starts_with(name))
        .filter_map(|line| line.rsplit_once(' '))
        .filter_map(|(_, value)| value.parse::<u64>().ok())
        .sum()
}

struct Client {
    socket: UdpSocket,
    quic: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
}

impl Client {
    fn connect_with_config(
        peer: SocketAddr,
        source_ip: std::net::IpAddr,
        server_name: &str,
        mut config: quiche::Config,
    ) -> anyhow::Result<Self> {
        let socket = UdpSocket::bind(SocketAddr::new(source_ip, 0))?;
        socket.connect(peer)?;
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let local = socket.local_addr()?;
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        boring::rand::rand_bytes(&mut scid).map_err(|_| anyhow::anyhow!("RNG failed"))?;

        let quic = quiche::connect(
            Some(server_name),
            &quiche::ConnectionId::from_ref(&scid),
            local,
            peer,
            &mut config,
        )?;

        Ok(Self {
            socket,
            quic,
            h3: None,
        })
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        let mut out = [0u8; MAX_DATAGRAM_SIZE];
        loop {
            match self.quic.send(&mut out) {
                Ok((len, _)) => loop {
                    match self.socket.send(&out[..len]) {
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        result => {
                            result?;
                            break;
                        }
                    }
                },
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => anyhow::bail!("QUIC send: {e}"),
            }
        }
    }

    fn init_h3(&mut self) -> anyhow::Result<()> {
        let mut config = quiche::h3::Config::new()?;
        config.enable_extended_connect(true);
        self.h3 = Some(quiche::h3::Connection::with_transport(
            &mut self.quic,
            &config,
        )?);
        Ok(())
    }
}

fn enlarge_udp_buffers(socket: &UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Shared relay forwarding latency and sleep-slack metrics across both directions.
#[derive(Default)]
struct RelayStats {
    packets: AtomicU64,
    delay_us_total: AtomicU64,
    delay_us_max: AtomicU64,
    overshoot_us_total: AtomicU64,
    overshoot_us_max: AtomicU64,
}

impl RelayStats {
    fn record(&self, enqueued_at: Instant, release_at: Instant, sent_at: Instant) {
        let delay_us = sent_at
            .saturating_duration_since(enqueued_at)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        let overshoot_us = sent_at
            .saturating_duration_since(release_at)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.delay_us_total.fetch_add(delay_us, Ordering::Relaxed);
        self.delay_us_max.fetch_max(delay_us, Ordering::Relaxed);
        self.overshoot_us_total
            .fetch_add(overshoot_us, Ordering::Relaxed);
        self.overshoot_us_max
            .fetch_max(overshoot_us, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (f64, f64, f64, f64) {
        let packets = self.packets.load(Ordering::Acquire);
        if packets == 0 {
            return (0.0, 0.0, 0.0, 0.0);
        }
        let avg_delay_ms =
            self.delay_us_total.load(Ordering::Acquire) as f64 / packets as f64 / 1_000.0;
        let max_delay_ms = self.delay_us_max.load(Ordering::Acquire) as f64 / 1_000.0;
        let avg_overshoot_ms =
            self.overshoot_us_total.load(Ordering::Acquire) as f64 / packets as f64 / 1_000.0;
        let max_overshoot_ms = self.overshoot_us_max.load(Ordering::Acquire) as f64 / 1_000.0;
        (
            avg_delay_ms,
            max_delay_ms,
            avg_overshoot_ms,
            max_overshoot_ms,
        )
    }
}

struct DelayedPacket {
    enqueued_at: Instant,
    release_at: Instant,
    payload: Vec<u8>,
}

/// Symmetric loopback UDP delay relay introducing a fixed one-way latency in
/// each direction while coalescing sub-millisecond burst gaps to avoid OS sleep
/// slack throttling on virtualized runners.
struct UdpDelayRelay {
    client_entry: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<RelayStats>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl UdpDelayRelay {
    fn start(server_addr: SocketAddr, one_way_delay: Duration) -> Self {
        let client_sock = Arc::new(UdpSocket::bind(ephemeral_addr()).unwrap());
        let server_sock = Arc::new(UdpSocket::bind(ephemeral_addr()).unwrap());
        enlarge_udp_buffers(&client_sock);
        enlarge_udp_buffers(&server_sock);
        client_sock
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        server_sock
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();

        let client_entry = client_sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(RelayStats::default());
        let client_peer: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let (c2s_tx, c2s_rx) = std::sync::mpsc::channel::<DelayedPacket>();
        let (s2c_tx, s2c_rx) = std::sync::mpsc::channel::<DelayedPacket>();

        let t_c_reader = {
            let sock = Arc::clone(&client_sock);
            let stop = Arc::clone(&stop);
            let client_peer = Arc::clone(&client_peer);
            std::thread::spawn(move || {
                let mut buf = [0u8; 65_535];
                while !stop.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            let enqueued_at = Instant::now();
                            let release_at = enqueued_at + one_way_delay;
                            {
                                let mut guard = client_peer.lock().unwrap();
                                if *guard != Some(src) {
                                    *guard = Some(src);
                                }
                            }
                            if c2s_tx
                                .send(DelayedPacket {
                                    enqueued_at,
                                    release_at,
                                    payload: buf[..len].to_vec(),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
        };

        let t_c_sender = {
            let sock = Arc::clone(&server_sock);
            let stop = Arc::clone(&stop);
            let stats = Arc::clone(&stats);
            std::thread::spawn(move || {
                let mut pending: VecDeque<DelayedPacket> = VecDeque::new();
                while !stop.load(Ordering::Relaxed) {
                    let next = match pending.pop_front() {
                        Some(item) => item,
                        None => match c2s_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(item) => item,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        },
                    };
                    let wait = next.release_at.saturating_duration_since(Instant::now());
                    if wait > RELAY_COALESCE_TOLERANCE {
                        std::thread::sleep(wait);
                    }
                    let sent_at = Instant::now();
                    if sock.send_to(&next.payload, server_addr).is_ok() {
                        stats.record(next.enqueued_at, next.release_at, sent_at);
                    }
                    let burst_cutoff = sent_at + RELAY_COALESCE_TOLERANCE;
                    while let Ok(item) = c2s_rx.try_recv() {
                        if item.release_at <= burst_cutoff {
                            let sent_at = Instant::now();
                            if sock.send_to(&item.payload, server_addr).is_ok() {
                                stats.record(item.enqueued_at, item.release_at, sent_at);
                            }
                        } else {
                            pending.push_back(item);
                            break;
                        }
                    }
                }
            })
        };

        let t_s_reader = {
            let sock = Arc::clone(&server_sock);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut buf = [0u8; 65_535];
                while !stop.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((len, src)) if src == server_addr => {
                            let enqueued_at = Instant::now();
                            let release_at = enqueued_at + one_way_delay;
                            if s2c_tx
                                .send(DelayedPacket {
                                    enqueued_at,
                                    release_at,
                                    payload: buf[..len].to_vec(),
                                })
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
        };

        let t_s_sender = {
            let sock = Arc::clone(&client_sock);
            let stop = Arc::clone(&stop);
            let stats = Arc::clone(&stats);
            let client_peer = Arc::clone(&client_peer);
            std::thread::spawn(move || {
                let mut pending: VecDeque<DelayedPacket> = VecDeque::new();
                while !stop.load(Ordering::Relaxed) {
                    let next = match pending.pop_front() {
                        Some(item) => item,
                        None => match s2c_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(item) => item,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        },
                    };
                    let wait = next.release_at.saturating_duration_since(Instant::now());
                    if wait > RELAY_COALESCE_TOLERANCE {
                        std::thread::sleep(wait);
                    }
                    if let Some(target) = *client_peer.lock().unwrap() {
                        let sent_at = Instant::now();
                        if sock.send_to(&next.payload, target).is_ok() {
                            stats.record(next.enqueued_at, next.release_at, sent_at);
                        }
                        let burst_cutoff = sent_at + RELAY_COALESCE_TOLERANCE;
                        while let Ok(item) = s2c_rx.try_recv() {
                            if item.release_at <= burst_cutoff {
                                let sent_at = Instant::now();
                                if sock.send_to(&item.payload, target).is_ok() {
                                    stats.record(item.enqueued_at, item.release_at, sent_at);
                                }
                            } else {
                                pending.push_back(item);
                                break;
                            }
                        }
                    }
                }
            })
        };

        Self {
            client_entry,
            stop,
            stats,
            threads: vec![t_c_reader, t_c_sender, t_s_reader, t_s_sender],
        }
    }

    fn snapshot(&self) -> (f64, f64, f64, f64) {
        self.stats.snapshot()
    }
}

impl Drop for UdpDelayRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

fn connect_high_window_client(peer: SocketAddr) -> Client {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config.verify_peer(false);
    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();
    config.set_max_idle_timeout(30_000);
    config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_initial_max_data(CONN_WINDOW_BYTES);
    config.set_initial_max_stream_data_bidi_local(STREAM_WINDOW_BYTES);
    config.set_initial_max_stream_data_bidi_remote(STREAM_WINDOW_BYTES);
    config.set_initial_max_stream_data_uni(STREAM_WINDOW_BYTES);
    config.set_max_connection_window(CONN_WINDOW_BYTES);
    config.set_max_stream_window(STREAM_WINDOW_BYTES);
    config.set_initial_max_streams_bidi(16);
    config.set_initial_max_streams_uni(16);
    config.set_active_connection_id_limit(2);
    config.set_disable_active_migration(false);
    config.enable_dgram(true, 1024, 1024);

    let client =
        Client::connect_with_config(peer, "127.0.0.1".parse().unwrap(), "masque.example", config)
            .unwrap();
    enlarge_udp_buffers(&client.socket);
    client
        .socket
        .set_read_timeout(Some(Duration::from_millis(2)))
        .unwrap();
    client
}

fn recv_drain(client: &mut Client) -> usize {
    let mut buf = [0u8; 65_535];
    let mut packets = 0usize;
    let peer = client.socket.peer_addr().unwrap();
    let local = client.socket.local_addr().unwrap();
    loop {
        match client.socket.recv(&mut buf) {
            Ok(len) => {
                packets += 1;
                let info = quiche::RecvInfo {
                    from: peer,
                    to: local,
                };
                match client.quic.recv(&mut buf[..len], info) {
                    Ok(_) | Err(quiche::Error::Done) => {}
                    Err(err) => panic!("client QUIC recv failed: {err}"),
                }
                client
                    .socket
                    .set_nonblocking(true)
                    .expect("switch to nonblocking drain");
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                break;
            }
            Err(err) => panic!("client UDP recv failed: {err}"),
        }
    }
    if packets > 0 {
        let _ = client.socket.set_nonblocking(false);
        client
            .socket
            .set_read_timeout(Some(Duration::from_millis(2)))
            .unwrap();
    }
    packets
}

fn drive_high_rtt(client: &mut Client) {
    client.quic.on_timeout();
    client.flush().unwrap();
    recv_drain(client);
    client.quic.on_timeout();
    client.flush().unwrap();
}

fn wait_for_200(client: &mut Client, stream_id: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match client.h3.as_mut().unwrap().poll(&mut client.quic) {
            Ok((id, quiche::h3::Event::Headers { list, .. })) if id == stream_id => {
                assert!(
                    list.iter()
                        .any(|h| h.name() == b":status" && h.value() == b"200"),
                    "expected 200 status on stream {stream_id}"
                );
                return;
            }
            Ok(_) => {}
            Err(quiche::h3::Error::Done) => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for 200 on stream {stream_id}"
                );
                drive_high_rtt(client);
            }
            Err(err) => panic!("HTTP/3 error waiting for response: {err}"),
        }
    }
}

#[derive(Clone, Copy)]
struct DownloadOptions {
    one_way_delay: Option<Duration>,
    download_bytes: usize,
    mixed_udp: bool,
    enable_io_uring: bool,
    enable_udp_gso: bool,
    force_coarse_timer: bool,
}

fn spawn_bbr2_server(
    dir: &support::TempDir,
    enable_io_uring: bool,
    enable_udp_gso: bool,
    force_coarse_timer: bool,
) -> (RunningServer, SocketAddr) {
    let key = support::p256_key();
    let cert = support::self_signed_cert(&key, Some("server"), 0);
    let (cert, key_path) = write_pem(dir.path(), "server", &key, &cert);
    let mut config = ServerConfig::default();
    config.tls.cert_path = cert;
    config.tls.key_path = key_path;
    config.listeners[0].listen_addr = ephemeral_addr();
    config.listeners[0].shards = 1;
    config.listeners[0].auth.enabled = false;
    config.ip_proxy.enabled = false;
    config.tcp_proxy.enabled = true;
    config.tcp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    config.tcp_proxy.deny_targets.clear();
    config.udp_proxy.enabled = true;
    config.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    config.udp_proxy.deny_targets.clear();
    config.quic.cc_algorithm = "bbr2".into();
    config.quic.enable_io_uring = enable_io_uring;
    config.quic.enable_udp_gso = enable_udp_gso;
    config.quic.udp_recv_buffer_size = 2 * 1024 * 1024;
    config.quic.udp_send_buffer_size = 2 * 1024 * 1024;
    config.observability.listen_addr = Some(ephemeral_addr());

    let (bound_tx, bound_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut server = Server::bind(config).await.unwrap();
            if force_coarse_timer {
                server.force_coarse_timer_for_test();
            }
            let runtime_handle = server.runtime_handle_for_test();
            let addrs = server.listen_addrs();
            let obs = server.observability_addr();
            if bound_tx.send((addrs, obs, runtime_handle)).is_err() {
                return;
            }
            tokio::select! {
                _ = server.run() => {}
                _ = stop_rx => {}
            }
        });
    });

    let (addrs, obs, runtime) = bound_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let obs = obs.unwrap();
    (
        RunningServer {
            addrs,
            runtime,
            stop: Some(stop_tx),
            thread: Some(thread),
        },
        obs,
    )
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct WanRunStats {
    elapsed: Duration,
    throughput_mbps: f64,
    sustained_throughput_mbps: f64,
    max_stall_gap: Duration,
    bytes: usize,
    send_batches: u64,
    send_packets: u64,
    avg_packets_per_batch: f64,
    pacing_sleeps: u64,
    precise_pacing_sleeps: u64,
    avg_pacing_wakeup_overshoot_ms: f64,
    max_pacing_wakeup_overshoot_ms: f64,
    max_precise_pacing_horizon: Duration,
    max_coarse_pacing_horizon: Duration,
    relay_avg_delay_ms: f64,
    relay_max_delay_ms: f64,
    relay_avg_overshoot_ms: f64,
    relay_max_overshoot_ms: f64,
    closed_connections_observed: u64,
    server_sent_packets: u64,
    lost_packets: u64,
    server_max_cwnd: u64,
    server_max_bandwidth: u64,
    bandwidth_plateau_exits: u64,
    startup_loss_exits: u64,
    startup_exit_cwnd: u64,
    startup_exit_bandwidth: u64,
    uring_quic_send_submits: u64,
    uring_quic_send_sqes: u64,
    uring_quic_send_sqe_segments: u64,
    uring_quic_send_sqe_max_segments: u64,
    udp_gso_enabled: u64,
    io_uring_shards: u64,
    udp_echo_rtts_ms: Vec<u128>,
}

#[derive(Clone, Copy, Debug)]
struct WanRampProfile {
    min_peak_cwnd: u64,
    min_peak_bandwidth: u64,
    min_exit_cwnd: u64,
    min_exit_bandwidth: u64,
    min_sustained_mbps: f64,
}

const STRICT_WAN_PROFILE: WanRampProfile = WanRampProfile {
    min_peak_cwnd: MIN_RAMPED_CWND_BYTES,
    min_peak_bandwidth: MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC,
    min_exit_cwnd: MIN_RAMPED_CWND_BYTES,
    min_exit_bandwidth: MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC,
    min_sustained_mbps: MIN_SUSTAINED_THROUGHPUT_MBPS,
};

#[cfg_attr(target_os = "linux", allow(dead_code))]
const PORTABLE_PURE_TCP_WAN_PROFILE: WanRampProfile = WanRampProfile {
    min_peak_cwnd: MIN_RAMPED_CWND_BYTES,
    min_peak_bandwidth: MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC,
    min_exit_cwnd: MIN_RAMPED_CWND_BYTES,
    min_exit_bandwidth: 2 * INITIAL_1RTT_BYTES_PER_SEC,
    min_sustained_mbps: MIN_SUSTAINED_THROUGHPUT_MBPS,
};

// Without Linux timerfd, interactive mixed TCP+UDP flows restrict TCP prefetch
// to a single pacing boundary packet to protect datagram latency; under virtualized
// macOS kevent slack, sustained rate holds above 2 Mbps without stalls or loss.
const PORTABLE_MIXED_COARSE_WAN_PROFILE: WanRampProfile = WanRampProfile {
    min_peak_cwnd: MIN_RAMPED_CWND_BYTES,
    min_peak_bandwidth: INITIAL_1RTT_BYTES_PER_SEC,
    min_exit_cwnd: 2 * INITIAL_CWND_BYTES,
    min_exit_bandwidth: INITIAL_1RTT_BYTES_PER_SEC,
    min_sustained_mbps: 2.0,
};

fn assert_server_stats_collected(stats: &WanRunStats, expected_bytes: usize) {
    assert!(
        stats.closed_connections_observed >= 1,
        "server connection stats were never collected: {stats:?}"
    );
    let min_expected_packets = (expected_bytes / MAX_DATAGRAM_SIZE) as u64;
    assert!(
        stats.server_sent_packets >= min_expected_packets,
        "server sent packet count unexpectedly low (expected >= {min_expected_packets}): {stats:?}"
    );
}

fn validate_wan_ramp_and_progress(
    stats: &WanRunStats,
    expected_bytes: usize,
    profile: WanRampProfile,
) -> Result<(), String> {
    if stats.bytes != expected_bytes {
        return Err(format!(
            "incomplete download: got {} / {} bytes",
            stats.bytes, expected_bytes
        ));
    }
    if stats.closed_connections_observed < 1 {
        return Err("server connection stats were never collected".to_string());
    }
    let min_expected_packets = (expected_bytes / MAX_DATAGRAM_SIZE) as u64;
    if stats.server_sent_packets < min_expected_packets {
        return Err(format!(
            "server sent packet count unexpectedly low: {} < {}",
            stats.server_sent_packets, min_expected_packets
        ));
    }
    if stats.lost_packets != 0 {
        return Err(format!("unexpected packet loss: {}", stats.lost_packets));
    }
    if stats.startup_loss_exits != 0 {
        return Err(format!(
            "unexpected Startup Loss exit: {}",
            stats.startup_loss_exits
        ));
    }

    let peak_ramped_cwnd = stats.server_max_cwnd.max(stats.startup_exit_cwnd);
    if peak_ramped_cwnd < profile.min_peak_cwnd {
        return Err(format!(
            "BBRv2 cwnd failed to ramp: {peak_ramped_cwnd} < {}",
            profile.min_peak_cwnd
        ));
    }
    let peak_ramped_bw = stats.server_max_bandwidth.max(stats.startup_exit_bandwidth);
    if peak_ramped_bw < profile.min_peak_bandwidth {
        return Err(format!(
            "BBRv2 bandwidth estimate failed to ramp: {peak_ramped_bw} < {}",
            profile.min_peak_bandwidth
        ));
    }
    if stats.bandwidth_plateau_exits > 0 {
        if stats.startup_exit_cwnd < profile.min_exit_cwnd {
            return Err(format!(
                "premature BBRv2 BandwidthPlateau exit at low cwnd: {} < {}",
                stats.startup_exit_cwnd, profile.min_exit_cwnd
            ));
        }
        if stats.startup_exit_bandwidth < profile.min_exit_bandwidth {
            return Err(format!(
                "premature BBRv2 BandwidthPlateau exit at low bandwidth: {} < {}",
                stats.startup_exit_bandwidth, profile.min_exit_bandwidth
            ));
        }
    }
    if stats.sustained_throughput_mbps < profile.min_sustained_mbps {
        return Err(format!(
            "sustained post-ramp throughput stalled: {:.2} Mbps < {:.2} Mbps",
            stats.sustained_throughput_mbps, profile.min_sustained_mbps
        ));
    }
    if stats.max_stall_gap >= MAX_ALLOWED_STALL_GAP {
        return Err(format!(
            "download stalled for {:?} >= {MAX_ALLOWED_STALL_GAP:?}",
            stats.max_stall_gap
        ));
    }
    Ok(())
}

fn assert_wan_ramp_and_progress(
    stats: &WanRunStats,
    expected_bytes: usize,
    profile: WanRampProfile,
) {
    if let Err(reason) = validate_wan_ramp_and_progress(stats, expected_bytes, profile) {
        panic!("WAN BBRv2 ramp/progress check failed ({reason}): {stats:?}");
    }
}

fn run_download(options: DownloadOptions) -> WanRunStats {
    let _serial_guard = WAN_TEST_LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let DownloadOptions {
        one_way_delay,
        download_bytes,
        mixed_udp,
        enable_io_uring,
        enable_udp_gso,
        force_coarse_timer,
    } = options;
    let dir = support::TempDir::new("bbr2-wan-150ms");
    let (server, obs_addr) =
        spawn_bbr2_server(&dir, enable_io_uring, enable_udp_gso, force_coarse_timer);
    let runtime = server.runtime().clone();
    let relay = one_way_delay.map(|delay| UdpDelayRelay::start(server.addr(), delay));
    let target_peer = relay
        .as_ref()
        .map_or_else(|| server.addr(), |relay| relay.client_entry);

    let tcp_listener = std::net::TcpListener::bind(ephemeral_addr()).unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_thread = std::thread::spawn(move || {
        let (mut stream, _) = tcp_listener.accept().unwrap();
        let _ = socket2::SockRef::from(&stream).set_send_buffer_size(2 * 1024 * 1024);
        let chunk = [0x5Au8; 64 * 1024];
        let mut remaining = download_bytes;
        while remaining > 0 {
            let to_write = remaining.min(chunk.len());
            stream.write_all(&chunk[..to_write]).unwrap();
            remaining -= to_write;
        }
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    });

    let udp_stop = Arc::new(AtomicBool::new(false));
    let udp_thread_and_addr = if mixed_udp {
        let udp_target = UdpSocket::bind(ephemeral_addr()).unwrap();
        udp_target
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let udp_addr = udp_target.local_addr().unwrap();
        let stop = Arc::clone(&udp_stop);
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((len, src)) = udp_target.recv_from(&mut buf) {
                    let _ = udp_target.send_to(&buf[..len], src);
                }
            }
        });
        Some((udp_addr, handle))
    } else {
        None
    };

    let mut client = connect_high_window_client(target_peer);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !client.quic.is_established() {
        assert!(Instant::now() < deadline, "150ms QUIC handshake timed out");
        drive_high_rtt(&mut client);
    }
    client.init_h3().unwrap();

    let udp_stream = udp_thread_and_addr.as_ref().map(|(udp_addr, _)| {
        let path = format!(
            "/.well-known/masque/udp/{}/{}/",
            udp_addr.ip(),
            udp_addr.port()
        );
        let stream = client
            .h3
            .as_mut()
            .unwrap()
            .send_request(
                &mut client.quic,
                &[
                    quiche::h3::Header::new(b":method", b"CONNECT"),
                    quiche::h3::Header::new(b":protocol", b"connect-udp"),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":authority", b"localhost"),
                    quiche::h3::Header::new(b":path", path.as_bytes()),
                    quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                ],
                false,
            )
            .unwrap();
        client.flush().unwrap();
        wait_for_200(&mut client, stream, Duration::from_secs(5));
        stream
    });

    let tcp_authority = tcp_addr.to_string();
    let tcp_stream = client
        .h3
        .as_mut()
        .unwrap()
        .send_request(
            &mut client.quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", tcp_authority.as_bytes()),
            ],
            false,
        )
        .unwrap();
    client.flush().unwrap();
    wait_for_200(&mut client, tcp_stream, Duration::from_secs(5));

    let download_start = Instant::now();
    let download_deadline = download_start + Duration::from_secs(45);
    let ramp_mark_bytes = download_bytes / 4;
    let mut ramp_mark_elapsed: Option<Duration> = None;
    let mut first_data_at: Option<Instant> = None;
    let mut last_progress_at = download_start;
    let mut max_stall_gap = Duration::ZERO;
    let mut downloaded = 0usize;
    let mut tcp_finished = false;
    let mut body_buf = [0u8; 64 * 1024];
    let mut dgram_buf = [0u8; 2048];
    let mut udp_echo_rtts_ms = Vec::new();
    let mut next_probe_at = Instant::now() + Duration::from_millis(50);
    let mut pending_probe: Option<(u64, Instant)> = None;
    let mut probe_seq = 0u64;

    while !tcp_finished {
        assert!(
            Instant::now() < download_deadline,
            "BBRv2 download timed out (downloaded {downloaded}/{download_bytes})"
        );

        if let Some(udp_id) = udp_stream {
            let now = Instant::now();
            if pending_probe.is_none() && now >= next_probe_at {
                probe_seq += 1;
                let header = DatagramHeader::new(udp_id).unwrap();
                let payload = probe_seq.to_le_bytes();
                if client.quic.dgram_send(&header.encode(&payload)).is_ok() {
                    pending_probe = Some((probe_seq, now));
                    next_probe_at = now + Duration::from_millis(200);
                }
            }
        }

        drive_high_rtt(&mut client);

        if let Some(udp_id) = udp_stream {
            while let Ok(len) = client.quic.dgram_recv(&mut dgram_buf) {
                if let Ok(decoded) = masque::datagram::decode_ref(&dgram_buf[..len])
                    && decoded.stream_id == udp_id
                    && decoded.payload.len() == 8
                {
                    let seq = u64::from_le_bytes(decoded.payload.try_into().unwrap());
                    if let Some((expected, sent_at)) = pending_probe
                        && seq == expected
                    {
                        udp_echo_rtts_ms.push(sent_at.elapsed().as_millis());
                        pending_probe = None;
                    }
                }
            }
        }

        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok((id, quiche::h3::Event::Data)) if id == tcp_stream => {
                    while let Ok(len) = client.h3.as_mut().unwrap().recv_body(
                        &mut client.quic,
                        tcp_stream,
                        &mut body_buf,
                    ) {
                        assert!(body_buf[..len].iter().all(|b| *b == 0x5A));
                        if len > 0 {
                            let now = Instant::now();
                            if first_data_at.is_some() {
                                max_stall_gap = max_stall_gap
                                    .max(now.saturating_duration_since(last_progress_at));
                            } else {
                                first_data_at = Some(now);
                            }
                            last_progress_at = now;
                            downloaded += len;
                            if ramp_mark_elapsed.is_none() && downloaded >= ramp_mark_bytes {
                                ramp_mark_elapsed =
                                    Some(now.saturating_duration_since(download_start));
                            }
                        }
                    }
                }
                Ok((id, quiche::h3::Event::Finished)) if id == tcp_stream => {
                    let now = Instant::now();
                    if first_data_at.is_some() {
                        max_stall_gap =
                            max_stall_gap.max(now.saturating_duration_since(last_progress_at));
                    }
                    tcp_finished = true;
                }
                Ok((id, quiche::h3::Event::Reset(code))) if id == tcp_stream => {
                    panic!("TCP tunnel stream reset unexpectedly: {code}");
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(err) => panic!("HTTP/3 poll failed: {err}"),
            }
        }
    }

    let elapsed = download_start.elapsed();
    let _ = client.quic.close(true, 0x0, b"done");
    let _ = client.flush();
    for _ in 0..3 {
        let _ = recv_drain(&mut client);
        std::thread::sleep(Duration::from_millis(25));
    }

    let metrics_text = scrape_metrics(obs_addr);
    let send_batches = metric_total(&metrics_text, "masque_quic_send_batches_total");
    let send_packets = metric_total(&metrics_text, "masque_quic_send_packets_total");
    let udp_gso_enabled = metric_total(&metrics_text, "masque_quic_udp_gso_enabled{");
    let io_uring_shards = metric_total(&metrics_text, "masque_quic_io_uring_shards{");

    udp_stop.store(true, Ordering::Release);
    if let Some((_, handle)) = udp_thread_and_addr {
        let _ = handle.join();
    }
    tcp_thread.join().unwrap();
    let (relay_avg_delay_ms, relay_max_delay_ms, relay_avg_overshoot_ms, relay_max_overshoot_ms) =
        relay
            .as_ref()
            .map_or((0.0, 0.0, 0.0, 0.0), UdpDelayRelay::snapshot);
    drop(relay);
    drop(server);

    let pacing_sleeps = runtime.pacing_sleeps();
    let precise_pacing_sleeps = runtime.precise_pacing_sleeps();
    let pacing_wakeup_overshoot_us_total = runtime.pacing_wakeup_overshoot_us_total();
    let pacing_wakeup_overshoot_us_max = runtime.pacing_wakeup_overshoot_us_max();
    let avg_pacing_wakeup_overshoot_ms = if pacing_sleeps > 0 {
        pacing_wakeup_overshoot_us_total as f64 / pacing_sleeps as f64 / 1_000.0
    } else {
        0.0
    };
    let max_pacing_wakeup_overshoot_ms = pacing_wakeup_overshoot_us_max as f64 / 1_000.0;
    let max_precise_pacing_horizon = runtime.max_precise_pacing_horizon();
    let max_coarse_pacing_horizon = runtime.max_coarse_pacing_horizon();
    let closed_connections_observed = runtime.closed_connections_observed();
    let server_sent_packets = runtime.closed_quic_sent_packets();
    let lost_packets = runtime.closed_quic_lost_packets();
    let server_max_cwnd = runtime.closed_quic_max_cwnd();
    let server_max_bandwidth = runtime.closed_quic_max_bandwidth();
    let bandwidth_plateau_exits = runtime.closed_startup_bandwidth_plateau();
    let startup_loss_exits = runtime.closed_startup_loss_exits();
    let startup_exit_cwnd = runtime.closed_startup_exit_cwnd();
    let startup_exit_bandwidth = runtime.closed_startup_exit_bandwidth();
    let uring_quic_send_submits = runtime.uring_quic_send_submits();
    let uring_quic_send_sqes = runtime.uring_quic_send_sqes();
    let uring_quic_send_sqe_segments = runtime.uring_quic_send_sqe_segments();
    let uring_quic_send_sqe_max_segments = runtime.uring_quic_send_sqe_max_segments();

    let throughput_mbps = (downloaded as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
    let sustained_throughput_mbps = match ramp_mark_elapsed {
        Some(mark) if elapsed > mark && downloaded > ramp_mark_bytes => {
            let rem_bytes = downloaded - ramp_mark_bytes;
            let rem_secs = (elapsed - mark).as_secs_f64();
            (rem_bytes as f64 * 8.0) / rem_secs / 1_000_000.0
        }
        _ => throughput_mbps,
    };
    let avg_packets_per_batch = if send_batches > 0 {
        send_packets as f64 / send_batches as f64
    } else {
        0.0
    };

    WanRunStats {
        elapsed,
        throughput_mbps,
        sustained_throughput_mbps,
        max_stall_gap,
        bytes: downloaded,
        send_batches,
        send_packets,
        avg_packets_per_batch,
        pacing_sleeps,
        precise_pacing_sleeps,
        avg_pacing_wakeup_overshoot_ms,
        max_pacing_wakeup_overshoot_ms,
        max_precise_pacing_horizon,
        max_coarse_pacing_horizon,
        relay_avg_delay_ms,
        relay_max_delay_ms,
        relay_avg_overshoot_ms,
        relay_max_overshoot_ms,
        closed_connections_observed,
        server_sent_packets,
        lost_packets,
        server_max_cwnd,
        server_max_bandwidth,
        bandwidth_plateau_exits,
        startup_loss_exits,
        startup_exit_cwnd,
        startup_exit_bandwidth,
        uring_quic_send_submits,
        uring_quic_send_sqes,
        uring_quic_send_sqe_segments,
        uring_quic_send_sqe_max_segments,
        udp_gso_enabled,
        io_uring_shards,
        udp_echo_rtts_ms,
    }
}

#[test]
fn wan_ramp_validator_distinguishes_premature_and_post_ramp_plateaus() {
    let base = WanRunStats {
        elapsed: Duration::from_secs(2),
        throughput_mbps: 33.0,
        sustained_throughput_mbps: 45.0,
        max_stall_gap: Duration::from_millis(250),
        bytes: DOWNLOAD_BYTES,
        send_batches: 300,
        send_packets: 6_400,
        avg_packets_per_batch: 21.3,
        pacing_sleeps: 100,
        precise_pacing_sleeps: 0,
        avg_pacing_wakeup_overshoot_ms: 0.2,
        max_pacing_wakeup_overshoot_ms: 1.5,
        max_precise_pacing_horizon: Duration::from_millis(1),
        max_coarse_pacing_horizon: Duration::ZERO,
        relay_avg_delay_ms: 75.5,
        relay_max_delay_ms: 78.0,
        relay_avg_overshoot_ms: 0.5,
        relay_max_overshoot_ms: 3.0,
        closed_connections_observed: 1,
        server_sent_packets: 6_400,
        lost_packets: 0,
        server_max_cwnd: MIN_RAMPED_CWND_BYTES * 2,
        server_max_bandwidth: MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC * 2,
        bandwidth_plateau_exits: 0,
        startup_loss_exits: 0,
        startup_exit_cwnd: 0,
        startup_exit_bandwidth: 0,
        uring_quic_send_submits: 0,
        uring_quic_send_sqes: 0,
        uring_quic_send_sqe_segments: 0,
        uring_quic_send_sqe_max_segments: 0,
        udp_gso_enabled: 0,
        io_uring_shards: 0,
        udp_echo_rtts_ms: Vec::new(),
    };

    assert!(validate_wan_ramp_and_progress(&base, DOWNLOAD_BYTES, STRICT_WAN_PROFILE).is_ok());

    // Reaching a host/ASan CPU ceiling after ramping cwnd and bandwidth is valid.
    let mut post_ramp_plateau = base.clone();
    post_ramp_plateau.bandwidth_plateau_exits = 1;
    post_ramp_plateau.startup_exit_cwnd = MIN_RAMPED_CWND_BYTES;
    post_ramp_plateau.startup_exit_bandwidth = MIN_RAMPED_BANDWIDTH_BYTES_PER_SEC;
    assert!(
        validate_wan_ramp_and_progress(&post_ramp_plateau, DOWNLOAD_BYTES, STRICT_WAN_PROFILE)
            .is_ok()
    );

    // Premature BandwidthPlateau before cwnd expanded must fail.
    let mut premature_low_cwnd = post_ramp_plateau.clone();
    premature_low_cwnd.startup_exit_cwnd = INITIAL_CWND_BYTES;
    assert!(
        validate_wan_ramp_and_progress(&premature_low_cwnd, DOWNLOAD_BYTES, STRICT_WAN_PROFILE)
            .is_err()
    );

    // Premature BandwidthPlateau at a crushed pacing duty cycle must fail.
    let mut premature_low_bw = post_ramp_plateau.clone();
    premature_low_bw.startup_exit_bandwidth = INITIAL_1RTT_BYTES_PER_SEC;
    assert!(
        validate_wan_ramp_and_progress(&premature_low_bw, DOWNLOAD_BYTES, STRICT_WAN_PROFILE)
            .is_err()
    );

    // Portable coarse mixed TCP+UDP accepts CPU/kevent-limited 2.8+ Mbps without loss or stall,
    // while still catching low-cwnd premature plateau or stalled sustained throughput.
    let mut portable_mixed = base.clone();
    portable_mixed.sustained_throughput_mbps = 2.83;
    portable_mixed.server_max_cwnd = 206_456;
    portable_mixed.server_max_bandwidth = 405_225;
    portable_mixed.bandwidth_plateau_exits = 1;
    portable_mixed.startup_exit_cwnd = 117_931;
    portable_mixed.startup_exit_bandwidth = 363_829;
    assert!(
        validate_wan_ramp_and_progress(
            &portable_mixed,
            DOWNLOAD_BYTES,
            PORTABLE_MIXED_COARSE_WAN_PROFILE
        )
        .is_ok()
    );
    let mut portable_premature = portable_mixed;
    portable_premature.startup_exit_cwnd = INITIAL_CWND_BYTES;
    assert!(
        validate_wan_ramp_and_progress(
            &portable_premature,
            DOWNLOAD_BYTES,
            PORTABLE_MIXED_COARSE_WAN_PROFILE
        )
        .is_err()
    );

    // Stalled sustained throughput after exiting Startup must fail.
    let mut stalled_throughput = post_ramp_plateau.clone();
    stalled_throughput.sustained_throughput_mbps = 1.5;
    assert!(
        validate_wan_ramp_and_progress(&stalled_throughput, DOWNLOAD_BYTES, STRICT_WAN_PROFILE)
            .is_err()
    );
    assert!(
        validate_wan_ramp_and_progress(
            &stalled_throughput,
            DOWNLOAD_BYTES,
            PORTABLE_MIXED_COARSE_WAN_PROFILE
        )
        .is_err()
    );

    // Long forward-progress stall must fail.
    let mut stalled_gap = post_ramp_plateau;
    stalled_gap.max_stall_gap = MAX_ALLOWED_STALL_GAP;
    assert!(
        validate_wan_ramp_and_progress(&stalled_gap, DOWNLOAD_BYTES, STRICT_WAN_PROFILE).is_err()
    );

    // Startup exit due to excessive loss must fail.
    let mut loss_exit = base;
    loss_exit.startup_loss_exits = 1;
    assert!(
        validate_wan_ramp_and_progress(&loss_exit, DOWNLOAD_BYTES, STRICT_WAN_PROFILE).is_err()
    );
}

#[test]
fn bbr2_150ms_rtt_tokio_pure_tcp_download_ramps_without_premature_plateau() {
    let stats = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: false,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!(
        "[150ms BBR2 pure TCP] elapsed={:?} mbps={:.2} sustained_mbps={:.2} max_stall={:?} max_cwnd={} max_bw={} plateau={} exit_cwnd={} exit_bw={} batches={} pkts={} avg_pkts={:.2} sleeps={} precise={} wakeup_overshoot_avg={:.2}ms wakeup_overshoot_max={:.2}ms precise_horizon={:?} coarse_horizon={:?} relay_delay_avg={:.2}ms relay_delay_max={:.2}ms relay_overshoot_avg={:.2}ms relay_overshoot_max={:.2}ms srv_sent={} lost={}",
        stats.elapsed,
        stats.throughput_mbps,
        stats.sustained_throughput_mbps,
        stats.max_stall_gap,
        stats.server_max_cwnd,
        stats.server_max_bandwidth,
        stats.bandwidth_plateau_exits,
        stats.startup_exit_cwnd,
        stats.startup_exit_bandwidth,
        stats.send_batches,
        stats.send_packets,
        stats.avg_packets_per_batch,
        stats.pacing_sleeps,
        stats.precise_pacing_sleeps,
        stats.avg_pacing_wakeup_overshoot_ms,
        stats.max_pacing_wakeup_overshoot_ms,
        stats.max_precise_pacing_horizon,
        stats.max_coarse_pacing_horizon,
        stats.relay_avg_delay_ms,
        stats.relay_max_delay_ms,
        stats.relay_avg_overshoot_ms,
        stats.relay_max_overshoot_ms,
        stats.server_sent_packets,
        stats.lost_packets,
    );
    #[cfg(target_os = "linux")]
    let profile = STRICT_WAN_PROFILE;
    #[cfg(not(target_os = "linux"))]
    let profile = PORTABLE_PURE_TCP_WAN_PROFILE;
    assert_wan_ramp_and_progress(&stats, DOWNLOAD_BYTES, profile);
    #[cfg(target_os = "linux")]
    {
        assert!(
            stats.precise_pacing_sleeps > 0,
            "Linux Tokio path must wake pacing deadlines via timerfd: {stats:?}"
        );
        assert_eq!(stats.max_precise_pacing_horizon, Duration::from_millis(1));
        assert_eq!(stats.max_coarse_pacing_horizon, Duration::ZERO);
    }
    #[cfg(not(target_os = "linux"))]
    assert!(
        stats.max_coarse_pacing_horizon >= Duration::from_millis(4),
        "coarse runtime path must widen high-RTT pacing horizon beyond 1ms: {stats:?}"
    );
}

#[test]
fn bbr2_150ms_rtt_tokio_mixed_tcp_and_udp_download_ramps_without_premature_plateau_or_udp_hol() {
    let stats = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: true,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!("[150ms BBR2 mixed TCP+UDP] {stats:?}");
    #[cfg(target_os = "linux")]
    let profile = STRICT_WAN_PROFILE;
    #[cfg(not(target_os = "linux"))]
    let profile = PORTABLE_MIXED_COARSE_WAN_PROFILE;
    assert_wan_ramp_and_progress(&stats, DOWNLOAD_BYTES, profile);
    assert!(
        !stats.udp_echo_rtts_ms.is_empty(),
        "expected UDP echo probes during TCP download: {stats:?}"
    );
    for rtt in &stats.udp_echo_rtts_ms {
        assert!(
            *rtt < 1_000,
            "UDP echo RTT degraded during mixed TCP+UDP download: {stats:?}"
        );
    }
    #[cfg(target_os = "linux")]
    {
        assert!(
            stats.precise_pacing_sleeps > 0,
            "Linux Tokio mixed TCP+UDP path must use timerfd precise pacing: {stats:?}"
        );
        assert_eq!(stats.max_precise_pacing_horizon, Duration::from_millis(1));
        assert_eq!(stats.max_coarse_pacing_horizon, Duration::ZERO);
    }
    #[cfg(not(target_os = "linux"))]
    assert!(
        stats.max_coarse_pacing_horizon >= Duration::from_millis(4),
        "coarse runtime path must widen high-RTT mixed TCP+UDP pacing horizon beyond 1ms: {stats:?}"
    );
}

#[test]
fn bbr2_150ms_rtt_coarse_timer_fallback_pure_tcp_and_mixed_tcp_udp() {
    let pure = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: false,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: true,
    });
    let mixed = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: true,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: true,
    });
    eprintln!("[150ms BBR2 coarse pure TCP] {pure:?}");
    eprintln!("[150ms BBR2 coarse mixed TCP+UDP] {mixed:?}");
    assert_eq!(pure.precise_pacing_sleeps, 0);
    assert_eq!(mixed.precise_pacing_sleeps, 0);
    assert!(
        pure.max_coarse_pacing_horizon >= Duration::from_millis(4),
        "coarse pure TCP must widen pacing horizon at 150ms RTT: {pure:?}"
    );
    assert!(
        mixed.max_coarse_pacing_horizon >= Duration::from_millis(4),
        "coarse mixed TCP+UDP must widen pacing horizon at 150ms RTT: {mixed:?}"
    );
    #[cfg(target_os = "linux")]
    let (pure_profile, mixed_profile) = (STRICT_WAN_PROFILE, STRICT_WAN_PROFILE);
    #[cfg(not(target_os = "linux"))]
    let (pure_profile, mixed_profile) = (
        PORTABLE_PURE_TCP_WAN_PROFILE,
        PORTABLE_MIXED_COARSE_WAN_PROFILE,
    );
    assert_wan_ramp_and_progress(&pure, DOWNLOAD_BYTES, pure_profile);
    assert_wan_ramp_and_progress(&mixed, DOWNLOAD_BYTES, mixed_profile);
    assert!(!mixed.udp_echo_rtts_ms.is_empty(), "{mixed:?}");
    for rtt in &mixed.udp_echo_rtts_ms {
        assert!(
            *rtt < 1_000,
            "UDP echo RTT degraded during coarse mixed TCP+UDP download: {mixed:?}"
        );
    }
}

#[test]
fn bbr2_loopback_tokio_single_connection_batches_past_two_packet_quantum() {
    let stats = run_download(DownloadOptions {
        one_way_delay: None,
        download_bytes: LOOPBACK_BATCH_BYTES,
        mixed_udp: false,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!("[loopback BBR2 Tokio batching] {stats:?}");
    assert_eq!(stats.bytes, LOOPBACK_BATCH_BYTES);
    assert_server_stats_collected(&stats, LOOPBACK_BATCH_BYTES);
    assert_eq!(stats.lost_packets, 0, "{stats:?}");
    assert!(
        stats.avg_packets_per_batch > 10.0,
        "BBRv2 minimum send_quantum must not cap single-connection Tokio batches to 2 packets: {stats:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn bbr2_150ms_rtt_io_uring_pure_tcp_and_mixed_tcp_udp() {
    if !Server::io_uring_supported_for_test() {
        return;
    }

    let pure = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: false,
        enable_io_uring: true,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    let mixed = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: true,
        enable_io_uring: true,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!("[150ms BBR2 io_uring pure TCP] {pure:?}");
    eprintln!("[150ms BBR2 io_uring mixed TCP+UDP] {mixed:?}");

    let min_expected_sqe_segments = (DOWNLOAD_BYTES / MAX_DATAGRAM_SIZE) as u64;
    for stats in [&pure, &mixed] {
        assert_eq!(
            stats.io_uring_shards, 1,
            "expected io_uring shard to remain active instead of falling back to Tokio: {stats:?}"
        );
        assert_wan_ramp_and_progress(stats, DOWNLOAD_BYTES, STRICT_WAN_PROFILE);
        assert!(stats.uring_quic_send_submits > 0, "{stats:?}");
        assert!(stats.uring_quic_send_sqes > 0, "{stats:?}");
        assert!(
            stats.uring_quic_send_sqe_segments >= min_expected_sqe_segments,
            "io_uring SQE segment count unexpectedly low (expected >= {min_expected_sqe_segments}): {stats:?}"
        );
        let packets_per_submit =
            stats.server_sent_packets as f64 / stats.uring_quic_send_submits as f64;
        assert!(
            packets_per_submit > 3.0,
            "io_uring outbound batching regressed toward 2-packet send_quantum cutoff (packets_per_submit={packets_per_submit:.2}): {stats:?}"
        );
    }

    assert!(
        !mixed.udp_echo_rtts_ms.is_empty(),
        "expected UDP echo probes during io_uring mixed TCP+UDP download: {mixed:?}"
    );
    for rtt in &mixed.udp_echo_rtts_ms {
        assert!(
            *rtt < 1_000,
            "UDP echo RTT degraded during io_uring mixed TCP+UDP download: {mixed:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bbr2_loopback_io_uring_single_connection_batches_past_two_packet_quantum() {
    if !Server::io_uring_supported_for_test() {
        return;
    }

    let stats = run_download(DownloadOptions {
        one_way_delay: None,
        download_bytes: LOOPBACK_BATCH_BYTES,
        mixed_udp: false,
        enable_io_uring: true,
        enable_udp_gso: true,
        force_coarse_timer: false,
    });
    eprintln!("[loopback BBR2 io_uring batching] {stats:?}");
    assert_eq!(stats.io_uring_shards, 1, "{stats:?}");
    assert_eq!(
        stats.udp_gso_enabled, 1,
        "expected UDP GSO to remain enabled on Linux loopback: {stats:?}"
    );
    assert_eq!(stats.bytes, LOOPBACK_BATCH_BYTES);
    assert_server_stats_collected(&stats, LOOPBACK_BATCH_BYTES);
    assert_eq!(stats.lost_packets, 0, "{stats:?}");
    assert!(stats.uring_quic_send_submits > 0, "{stats:?}");
    assert!(stats.uring_quic_send_sqes > 0, "{stats:?}");
    let min_expected_sqe_segments = (LOOPBACK_BATCH_BYTES / MAX_DATAGRAM_SIZE) as u64;
    assert!(
        stats.uring_quic_send_sqe_segments >= min_expected_sqe_segments,
        "io_uring SQE segment count unexpectedly low (expected >= {min_expected_sqe_segments}): {stats:?}"
    );
    let packets_per_submit =
        stats.server_sent_packets as f64 / stats.uring_quic_send_submits as f64;
    assert!(
        packets_per_submit > 8.0,
        "BBRv2 minimum send_quantum must not cap single-connection io_uring batches to 2 packets (packets_per_submit={packets_per_submit:.2}): {stats:?}"
    );
    let avg_segments_per_sqe =
        stats.uring_quic_send_sqe_segments as f64 / stats.uring_quic_send_sqes as f64;
    assert!(
        avg_segments_per_sqe > 8.0,
        "BBRv2 minimum send_quantum must not cap per-SQE GSO coalescing to 2 segments (avg_segments_per_sqe={avg_segments_per_sqe:.2}): {stats:?}"
    );
    assert!(
        stats.uring_quic_send_sqe_max_segments > 8,
        "expected GSO SendMsg SQEs to coalesce past 8 segments (max={}): {stats:?}",
        stats.uring_quic_send_sqe_max_segments
    );
}
