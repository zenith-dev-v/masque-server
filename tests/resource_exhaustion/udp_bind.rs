use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use quiche::h3::NameValue as _;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

use masque::capsule::decoder::CapsuleDecoder;
use masque::capsule::{CapsuleFrame, CompressionAssign, CompressionTarget, encoder};
use masque::wire_udp_bind::parse_proxy_public_address;

use super::{
    ChildServer, TempDir, connect_h2, http_get, metric_sum, process_fd_count, process_rss_bytes,
    unused_tcp_addr, wait_for_metric_zero, wait_ready, write_identity,
};

const MAX_TUNNELS: usize = 4;
const MAX_BIND_CONTEXTS: usize = 8;
const H2_FLOOD_ATTEMPTS: usize = 24;
const H3_FLOOD_ATTEMPTS: usize = 12;
const NO_CONTEXT_PACKETS: usize = 1_024;
const WAIT: Duration = Duration::from_secs(5);

fn connect_udp_bind_wildcard_request() -> Request<()> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri("https://localhost/.well-known/masque/udp/*/*/")
        .header("capsule-protocol", "?1")
        .header("connect-udp-bind", "?1")
        .body(())
        .unwrap();
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    request
}

async fn read_bind_control_replies(body: &mut h2::RecvStream, expected: usize) -> (usize, usize) {
    let mut decoder = CapsuleDecoder::with_max_capsule_size(64 * 1024);
    let mut acks = 0usize;
    let mut closes = 0usize;
    timeout(WAIT, async {
        while acks + closes < expected {
            let chunk = body
                .data()
                .await
                .expect("CONNECT-UDP Bind stream closed early")
                .expect("CONNECT-UDP Bind receive error");
            body.flow_control().release_capacity(chunk.len()).unwrap();
            for frame in decoder.decode(&chunk).unwrap() {
                match frame {
                    CapsuleFrame::CompressionAck(_) => acks += 1,
                    CapsuleFrame::CompressionClose(_) => closes += 1,
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("timed out waiting for pipelined COMPRESSION_* replies");
    (acks, closes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "scheduled Linux resource pressure verification"]
async fn connect_udp_bind_flood_and_contexts_stay_bounded() {
    let directory = TempDir::new();
    let (cert, key) = write_identity(directory.path());
    let h2_addr = unused_tcp_addr(&[]);
    let obs_addr = unused_tcp_addr(&[h2_addr.port()]);
    let h3_probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let h3_addr = h3_probe.local_addr().unwrap();
    drop(h3_probe);

    let config_path = directory.path().join("masque-udp-bind.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"[server]
idle_timeout_secs = 30
max_connections = 16
max_connections_per_ip = 8
max_tunnels_per_connection = {MAX_TUNNELS}

[tls]
cert_path = {cert:?}
key_path = {key:?}

[tcp_proxy]
enabled = false

[udp_proxy]
enabled = true
enable_bind = true
bind_max_contexts = {MAX_BIND_CONTEXTS}
bind_public_addresses = ["127.0.0.1"]
allow_targets = ["127.0.0.0/8"]
deny_targets = ["10.0.0.0/8"]

[ip_proxy]
enabled = false

[observability]
listen_addr = "{obs_addr}"

[[listeners]]
listen_addr = "{h2_addr}"
transport = "http2"
shards = 1
[listeners.auth]
enabled = false

[[listeners]]
listen_addr = "{h3_addr}"
transport = "http3"
shards = 1
[listeners.auth]
enabled = false
"#
        ),
    )
    .unwrap();

    let server_binary = std::env::var_os("MASQUE_RESOURCE_SERVER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_masque-server")));
    let mut child = Command::new(server_binary)
        .arg("--config")
        .arg(&config_path)
        .env("RUST_LOG", "error")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(&mut child, obs_addr).await;
    let server = ChildServer(child);
    let pid = server.pid();
    let baseline_fds = process_fd_count(pid);
    let baseline_rss = process_rss_bytes(pid);
    let mut peak_fds = baseline_fds;
    let mut peak_rss = baseline_rss;

    // Phase 1a: Wildcard */* CONNECT-UDP Bind flood on HTTP/2.
    let (h2_client, h2_driver) = connect_h2(h2_addr).await;
    let mut h2_pending = Vec::with_capacity(H2_FLOOD_ATTEMPTS);
    for _ in 0..H2_FLOOD_ATTEMPTS {
        let mut sender = h2_client.clone().ready().await.unwrap();
        h2_pending.push(
            sender
                .send_request(connect_udp_bind_wildcard_request(), false)
                .unwrap(),
        );
    }
    let mut h2_open = Vec::new();
    let mut h2_rejected = 0usize;
    for (response_fut, send_stream) in h2_pending {
        let response = timeout(WAIT, response_fut).await.unwrap().unwrap();
        match response.status() {
            StatusCode::OK => {
                assert_eq!(
                    response
                        .headers()
                        .get("connect-udp-bind")
                        .and_then(|v| v.to_str().ok()),
                    Some("?1")
                );
                let public_raw = response
                    .headers()
                    .get("proxy-public-address")
                    .and_then(|v| v.to_str().ok())
                    .expect("missing proxy-public-address");
                let public_addr: SocketAddr = parse_proxy_public_address(public_raw)
                    .expect("invalid proxy-public-address")
                    .into_iter()
                    .next()
                    .expect("empty proxy-public-address");
                h2_open.push((public_addr, send_stream, response.into_body()));
            }
            StatusCode::SERVICE_UNAVAILABLE => h2_rejected += 1,
            other => panic!("unexpected H2 UDP Bind flood status: {other}"),
        }
    }
    assert_eq!(h2_open.len(), MAX_TUNNELS);
    assert_eq!(h2_rejected, H2_FLOOD_ATTEMPTS - MAX_TUNNELS);
    peak_fds = peak_fds.max(process_fd_count(pid));
    peak_rss = peak_rss.max(process_rss_bytes(pid));

    // Phase 2: Pipeline 32 COMPRESSION_ASSIGN capsules on one H2 */* stream:
    // 8 denied first (policy drop before capacity fills), 8 allowed (fill bind_max_contexts),
    // and 16 extra allowed (capacity overflow).
    let echo_target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = echo_target.local_addr().unwrap().port();
    let (bound_addr, mut send_stream, mut recv_body) = h2_open.remove(0);

    let mut pipelined = Vec::new();
    for i in 0..32u64 {
        let context_id = (i + 1) * 2;
        let target = if i < 8 {
            CompressionTarget::V4(Ipv4Addr::new(10, 0, 0, 1), 53 + i as u16)
        } else {
            let mut port = echo_port;
            for _ in 0..(i - 8) {
                port = port.wrapping_add(1);
                if port == 0 {
                    port = 1;
                }
            }
            CompressionTarget::V4(Ipv4Addr::LOCALHOST, port)
        };
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign { context_id, target }),
            &mut pipelined,
        );
    }
    send_stream
        .send_data(Bytes::from(pipelined), false)
        .unwrap();
    let (acks, closes) = read_bind_control_replies(&mut recv_body, 32).await;
    assert_eq!(acks, MAX_BIND_CONTEXTS);
    assert_eq!(closes, 32 - MAX_BIND_CONTEXTS);

    let metrics = http_get(obs_addr, "/metrics").await.unwrap();
    assert!(
        metric_sum(&metrics, "masque_udp_bind_policy_drops_total", &[]) >= 8,
        "expected policy drops for denied COMPRESSION_ASSIGN capsules"
    );

    // Phase 3: Unregistered inbound UDP flood + verify registered context 2 still echoes.
    let rogue = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let junk = [0x42u8; 64];
    for _ in 0..NO_CONTEXT_PACKETS {
        let _ = rogue.send_to(&junk, bound_addr).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let metrics = http_get(obs_addr, "/metrics").await.unwrap();
    assert!(
        metric_sum(&metrics, "masque_udp_bind_no_context_drops_total", &[]) > 0,
        "expected no-context drop counter to increase"
    );

    // Echo through registered context_id = 18 (0x12, bound to localhost:echo_port).
    let mut dgram_cap = Vec::new();
    let mut dgram_payload = vec![18u8];
    dgram_payload.extend_from_slice(b"still-alive");
    encoder::encode(&CapsuleFrame::Datagram(dgram_payload), &mut dgram_cap);
    send_stream
        .send_data(Bytes::from(dgram_cap), false)
        .unwrap();
    let mut echo_buf = [0u8; 128];
    let (len, peer) = timeout(WAIT, echo_target.recv_from(&mut echo_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo_buf[..len], b"still-alive");
    echo_target.send_to(b"still-alive", peer).await.unwrap();
    let mut dgram_decoder = CapsuleDecoder::with_max_capsule_size(64 * 1024);
    let echoed = timeout(WAIT, async {
        loop {
            let chunk = recv_body.data().await.unwrap().unwrap();
            recv_body
                .flow_control()
                .release_capacity(chunk.len())
                .unwrap();
            for frame in dgram_decoder.decode(&chunk).unwrap() {
                if let CapsuleFrame::Datagram(data) = frame {
                    return data;
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(echoed, b"\x12still-alive");
    peak_fds = peak_fds.max(process_fd_count(pid));
    peak_rss = peak_rss.max(process_rss_bytes(pid));

    drop(send_stream);
    drop(recv_body);
    drop(h2_open);
    drop(h2_client);
    h2_driver.abort();
    wait_for_metric_zero(obs_addr, "masque_connections_active").await;

    // Phase 1b: Wildcard */* CONNECT-UDP Bind flood on HTTP/3.
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    sock.connect(h3_addr).await.unwrap();
    let local = sock.local_addr().unwrap();
    let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    qcfg.verify_peer(false);
    qcfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();
    qcfg.set_initial_max_data(512 * 1024);
    qcfg.set_initial_max_stream_data_bidi_local(64 * 1024);
    qcfg.set_initial_max_stream_data_bidi_remote(64 * 1024);
    qcfg.set_initial_max_stream_data_uni(64 * 1024);
    qcfg.set_initial_max_streams_bidi(32);
    qcfg.set_initial_max_streams_uni(16);
    qcfg.enable_dgram(true, 64, 64);
    qcfg.set_max_idle_timeout(5_000);
    let cid = [0x33u8; 16];
    let mut conn = quiche::connect(
        Some("localhost"),
        &quiche::ConnectionId::from_ref(&cid),
        local,
        h3_addr,
        &mut qcfg,
    )
    .unwrap();
    let mut out = [0u8; 1_350];
    let mut inp = [0u8; 8_192];
    let deadline = Instant::now() + WAIT;
    while !conn.is_established() {
        assert!(Instant::now() < deadline, "H3 handshake timed out");
        while let Ok((len, _)) = conn.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let next = conn
            .timeout()
            .map_or(deadline, |d| deadline.min(Instant::now() + d));
        match timeout_at(next, sock.recv(&mut inp)).await {
            Ok(Ok(len)) => {
                let _ = conn.recv(
                    &mut inp[..len],
                    quiche::RecvInfo {
                        from: h3_addr,
                        to: local,
                    },
                );
            }
            Ok(Err(e)) => panic!("H3 recv failed: {e}"),
            Err(_) => conn.on_timeout(),
        }
    }
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut h3 = quiche::h3::Connection::with_transport(&mut conn, &h3_cfg).unwrap();
    let mut h3_ok = 0usize;
    let mut h3_503 = 0usize;
    for _ in 0..H3_FLOOD_ATTEMPTS {
        h3.send_request(
            &mut conn,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":protocol", b"connect-udp"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"localhost"),
                quiche::h3::Header::new(b":path", b"/.well-known/masque/udp/*/*/"),
                quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                quiche::h3::Header::new(b"connect-udp-bind", b"?1"),
            ],
            false,
        )
        .unwrap();
    }
    let deadline = Instant::now() + WAIT;
    while h3_ok + h3_503 < H3_FLOOD_ATTEMPTS {
        assert!(
            Instant::now() < deadline,
            "H3 UDP Bind flood timed out (ok={h3_ok}, 503={h3_503})"
        );
        while let Ok((len, _)) = conn.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        while let Ok((_, event)) = h3.poll(&mut conn) {
            if let quiche::h3::Event::Headers { list, .. } = event {
                let status = list.iter().find(|h| h.name() == b":status").unwrap();
                match status.value() {
                    b"200" => h3_ok += 1,
                    b"503" => h3_503 += 1,
                    other => panic!(
                        "unexpected H3 UDP Bind flood status: {}",
                        String::from_utf8_lossy(other)
                    ),
                }
            }
        }
        if h3_ok + h3_503 >= H3_FLOOD_ATTEMPTS {
            break;
        }
        let next = conn
            .timeout()
            .map_or(deadline, |d| deadline.min(Instant::now() + d));
        match timeout_at(next, sock.recv(&mut inp)).await {
            Ok(Ok(len)) => {
                let _ = conn.recv(
                    &mut inp[..len],
                    quiche::RecvInfo {
                        from: h3_addr,
                        to: local,
                    },
                );
            }
            Ok(Err(e)) => panic!("H3 recv failed: {e}"),
            Err(_) => conn.on_timeout(),
        }
    }
    assert_eq!(h3_ok, MAX_TUNNELS);
    assert_eq!(h3_503, H3_FLOOD_ATTEMPTS - MAX_TUNNELS);
    peak_fds = peak_fds.max(process_fd_count(pid));
    peak_rss = peak_rss.max(process_rss_bytes(pid));

    conn.close(true, 0, b"").unwrap();
    while let Ok((len, _)) = conn.send(&mut out) {
        sock.send(&out[..len]).await.unwrap();
    }
    wait_for_metric_zero(obs_addr, "masque_connections_active").await;
    wait_for_metric_zero(obs_addr, "masque_tunnels_active").await;

    let close_deadline = Instant::now() + WAIT;
    while process_fd_count(pid) > baseline_fds + 4 {
        assert!(
            Instant::now() < close_deadline,
            "UDP Bind test retained descriptors: now={} baseline={baseline_fds}",
            process_fd_count(pid)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let fd_budget = baseline_fds + MAX_TUNNELS + 16;
    assert!(
        peak_fds <= fd_budget,
        "UDP Bind FD peak {peak_fds} exceeded budget {fd_budget} (baseline {baseline_fds})"
    );
    let rss_delta_limit_mib = std::env::var("MASQUE_RESOURCE_RSS_DELTA_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(256);
    let rss_delta = peak_rss.saturating_sub(baseline_rss);
    assert!(
        rss_delta <= rss_delta_limit_mib * 1024 * 1024,
        "UDP Bind RSS grew from {baseline_rss} to {peak_rss} bytes"
    );

    eprintln!(
        "UDP Bind resource pressure: h2_ok={}/{H2_FLOOD_ATTEMPTS} h3_ok={h3_ok}/{H3_FLOOD_ATTEMPTS} acks={acks} closes={closes}; FD baseline={baseline_fds} peak={peak_fds} limit={fd_budget}; RSS baseline={baseline_rss} peak={peak_rss} delta={rss_delta}",
        MAX_TUNNELS
    );
}
