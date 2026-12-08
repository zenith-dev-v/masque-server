//! High-RTT (150 ms) BBRv2 pacing and outbound batching regressions over loopback.

use super::*;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const ONE_WAY_DELAY: Duration = Duration::from_millis(75);
const DOWNLOAD_BYTES: usize = 12 * 1024 * 1024;
const LOOPBACK_BATCH_BYTES: usize = 4 * 1024 * 1024;
const STREAM_WINDOW_BYTES: u64 = 16 * 1024 * 1024;
const CONN_WINDOW_BYTES: u64 = 24 * 1024 * 1024;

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

/// Symmetric loopback UDP delay relay introducing a fixed one-way latency in
/// each direction without pacing or queueing distortion.
struct UdpDelayRelay {
    client_entry: SocketAddr,
    stop: Arc<AtomicBool>,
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
        let client_peer: Arc<std::sync::Mutex<Option<SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(None));

        let (c2s_tx, c2s_rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
        let (s2c_tx, s2c_rx) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();

        let t_c_reader = {
            let sock = Arc::clone(&client_sock);
            let stop = Arc::clone(&stop);
            let client_peer = Arc::clone(&client_peer);
            std::thread::spawn(move || {
                let mut buf = [0u8; 65_535];
                while !stop.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            let release_at = Instant::now() + one_way_delay;
                            {
                                let mut guard = client_peer.lock().unwrap();
                                if *guard != Some(src) {
                                    *guard = Some(src);
                                }
                            }
                            if c2s_tx.send((release_at, buf[..len].to_vec())).is_err() {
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
            std::thread::spawn(move || {
                let mut pending: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
                while !stop.load(Ordering::Relaxed) {
                    let next = match pending.pop_front() {
                        Some(item) => item,
                        None => match c2s_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(item) => item,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        },
                    };
                    let now = Instant::now();
                    if next.0 > now {
                        std::thread::sleep(next.0 - now);
                    }
                    let _ = sock.send_to(&next.1, server_addr);
                    while let Ok(item) = c2s_rx.try_recv() {
                        if item.0 <= Instant::now() {
                            let _ = sock.send_to(&item.1, server_addr);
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
                            let release_at = Instant::now() + one_way_delay;
                            if s2c_tx.send((release_at, buf[..len].to_vec())).is_err() {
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
            let client_peer = Arc::clone(&client_peer);
            std::thread::spawn(move || {
                let mut pending: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
                while !stop.load(Ordering::Relaxed) {
                    let next = match pending.pop_front() {
                        Some(item) => item,
                        None => match s2c_rx.recv_timeout(Duration::from_millis(20)) {
                            Ok(item) => item,
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        },
                    };
                    let now = Instant::now();
                    if next.0 > now {
                        std::thread::sleep(next.0 - now);
                    }
                    if let Some(target) = *client_peer.lock().unwrap() {
                        let _ = sock.send_to(&next.1, target);
                        while let Ok(item) = s2c_rx.try_recv() {
                            if item.0 <= Instant::now() {
                                let _ = sock.send_to(&item.1, target);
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
            threads: vec![t_c_reader, t_c_sender, t_s_reader, t_s_sender],
        }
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

    let client = Client::connect_with_config(
        peer,
        "127.0.0.1".parse().unwrap(),
        "masque.example",
        config,
        None,
    )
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
    dir: &TempDir,
    enable_io_uring: bool,
    enable_udp_gso: bool,
    force_coarse_timer: bool,
) -> (RunningServer, SocketAddr) {
    let key = p256_key();
    let (cert, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("server")),
    );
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
            observability: Some(obs),
            runtime,
            stop: Some(stop_tx),
            thread: Some(thread),
        },
        obs,
    )
}

#[derive(Debug)]
struct WanRunStats {
    elapsed: Duration,
    throughput_mbps: f64,
    bytes: usize,
    send_batches: u64,
    send_packets: u64,
    avg_packets_per_batch: f64,
    pacing_sleeps: u64,
    precise_pacing_sleeps: u64,
    closed_connections_observed: u64,
    server_sent_packets: u64,
    lost_packets: u64,
    bandwidth_plateau_exits: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    uring_quic_send_submits: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    uring_quic_send_sqes: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    uring_quic_send_sqe_segments: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    uring_quic_send_sqe_max_segments: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    udp_gso_enabled: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    io_uring_shards: u64,
    udp_echo_rtts_ms: Vec<u128>,
}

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

fn run_download(options: DownloadOptions) -> WanRunStats {
    let DownloadOptions {
        one_way_delay,
        download_bytes,
        mixed_udp,
        enable_io_uring,
        enable_udp_gso,
        force_coarse_timer,
    } = options;
    let dir = TempDir::new("bbr2-wan-150ms");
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
    let download_deadline = download_start + Duration::from_secs(20);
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
                        downloaded += len;
                    }
                }
                Ok((id, quiche::h3::Event::Finished)) if id == tcp_stream => {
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
    let client_plateau_exits = client
        .quic
        .path_stats()
        .filter(|s| {
            s.startup_exit
                .is_some_and(|e| e.reason == quiche::StartupExitReason::BandwidthPlateau)
        })
        .count();

    udp_stop.store(true, Ordering::Release);
    if let Some((_, handle)) = udp_thread_and_addr {
        let _ = handle.join();
    }
    tcp_thread.join().unwrap();
    drop(relay);
    drop(server);

    let pacing_sleeps = runtime.pacing_sleeps();
    let precise_pacing_sleeps = runtime.precise_pacing_sleeps();
    let closed_connections_observed = runtime.closed_connections_observed();
    let server_sent_packets = runtime.closed_quic_sent_packets();
    let lost_packets = runtime.closed_quic_lost_packets();
    let bandwidth_plateau_exits = runtime.closed_startup_bandwidth_plateau();
    let uring_quic_send_submits = runtime.uring_quic_send_submits();
    let uring_quic_send_sqes = runtime.uring_quic_send_sqes();
    let uring_quic_send_sqe_segments = runtime.uring_quic_send_sqe_segments();
    let uring_quic_send_sqe_max_segments = runtime.uring_quic_send_sqe_max_segments();
    assert_eq!(client_plateau_exits, 0, "unexpected client-side plateau");

    let throughput_mbps = (downloaded as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
    let avg_packets_per_batch = if send_batches > 0 {
        send_packets as f64 / send_batches as f64
    } else {
        0.0
    };

    WanRunStats {
        elapsed,
        throughput_mbps,
        bytes: downloaded,
        send_batches,
        send_packets,
        avg_packets_per_batch,
        pacing_sleeps,
        precise_pacing_sleeps,
        closed_connections_observed,
        server_sent_packets,
        lost_packets,
        bandwidth_plateau_exits,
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
fn bbr2_150ms_rtt_tokio_pure_tcp_download_ramps_without_bandwidth_plateau() {
    let stats = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: false,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!(
        "[150ms BBR2 pure TCP] elapsed={:?} mbps={:.2} batches={} pkts={} avg_pkts={:.2} sleeps={} precise={} closed_conns={} srv_sent={} lost={} plateau={}",
        stats.elapsed,
        stats.throughput_mbps,
        stats.send_batches,
        stats.send_packets,
        stats.avg_packets_per_batch,
        stats.pacing_sleeps,
        stats.precise_pacing_sleeps,
        stats.closed_connections_observed,
        stats.server_sent_packets,
        stats.lost_packets,
        stats.bandwidth_plateau_exits,
    );
    assert_eq!(stats.bytes, DOWNLOAD_BYTES);
    assert_server_stats_collected(&stats, DOWNLOAD_BYTES);
    assert_eq!(
        stats.bandwidth_plateau_exits, 0,
        "BBRv2 exited Startup prematurely via BandwidthPlateau: {stats:?}"
    );
    assert_eq!(
        stats.lost_packets, 0,
        "unexpected packet loss during 150ms loopback download: {stats:?}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        stats.precise_pacing_sleeps > 0,
        "Linux Tokio path must wake pacing deadlines via timerfd: {stats:?}"
    );
}

#[test]
fn bbr2_150ms_rtt_tokio_mixed_tcp_and_udp_download_ramps_without_plateau_or_udp_hol() {
    let stats = run_download(DownloadOptions {
        one_way_delay: Some(ONE_WAY_DELAY),
        download_bytes: DOWNLOAD_BYTES,
        mixed_udp: true,
        enable_io_uring: false,
        enable_udp_gso: false,
        force_coarse_timer: false,
    });
    eprintln!("[150ms BBR2 mixed TCP+UDP] {stats:?}");
    assert_eq!(stats.bytes, DOWNLOAD_BYTES);
    assert_server_stats_collected(&stats, DOWNLOAD_BYTES);
    assert_eq!(
        stats.bandwidth_plateau_exits, 0,
        "mixed TCP+UDP BBRv2 exited Startup prematurely via BandwidthPlateau: {stats:?}"
    );
    assert_eq!(
        stats.lost_packets, 0,
        "unexpected packet loss during mixed TCP+UDP 150ms download: {stats:?}"
    );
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
    assert!(
        stats.precise_pacing_sleeps > 0,
        "Linux Tokio mixed TCP+UDP path must use timerfd precise pacing: {stats:?}"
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
    assert_eq!(pure.bytes, DOWNLOAD_BYTES);
    assert_eq!(mixed.bytes, DOWNLOAD_BYTES);
    assert_server_stats_collected(&pure, DOWNLOAD_BYTES);
    assert_server_stats_collected(&mixed, DOWNLOAD_BYTES);
    assert_eq!(pure.bandwidth_plateau_exits, 0, "{pure:?}");
    assert_eq!(mixed.bandwidth_plateau_exits, 0, "{mixed:?}");
    assert_eq!(pure.lost_packets, 0, "{pure:?}");
    assert_eq!(mixed.lost_packets, 0, "{mixed:?}");
    assert!(!mixed.udp_echo_rtts_ms.is_empty(), "{mixed:?}");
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
        assert_eq!(stats.bytes, DOWNLOAD_BYTES);
        assert_server_stats_collected(stats, DOWNLOAD_BYTES);
        assert_eq!(stats.bandwidth_plateau_exits, 0, "{stats:?}");
        assert_eq!(stats.lost_packets, 0, "{stats:?}");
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
