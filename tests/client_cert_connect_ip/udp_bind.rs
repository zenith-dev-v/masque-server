//! HTTP/3 CONNECT-UDP Bind (`draft-ietf-masque-connect-udp-listen`) integration tests.

use std::net::SocketAddr;

use super::*;
use masque::capsule::{CapsuleFrame, CompressionAssign, CompressionTarget, encoder};
use masque::config::{BasicUser, IpTargetRestrictionSection, TargetRestrictionSection};
use masque::datagram;
use masque::wire_udp_bind::{
    self, decode_uncompressed_payload, encode_bound_datagram_payload, parse_proxy_public_address,
};

const REDIRECT_TIMEOUT: Duration = Duration::from_secs(5);

fn compression_target(addr: SocketAddr) -> CompressionTarget {
    match addr {
        SocketAddr::V4(v4) => CompressionTarget::V4(*v4.ip(), v4.port()),
        SocketAddr::V6(v6) => CompressionTarget::V6(*v6.ip(), v6.port()),
    }
}

fn bound_server_config(
    enable_bind: bool,
    bind_max_contexts: usize,
) -> (TempDir, PathBuf, PathBuf, ServerConfig) {
    let dir = TempDir::new("h3-udp-bind");
    let key = p256_key();
    let (cert, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = ServerConfig::default();
    config.tls.cert_path = cert.clone();
    config.tls.key_path = key_path.clone();
    config.listeners[0].listen_addr = ephemeral_addr();
    config.listeners[0].shards = 1;
    config.listeners[0].auth.enabled = false;
    config.tcp_proxy.enabled = false;
    config.ip_proxy.enabled = false;
    config.udp_proxy.enabled = true;
    config.udp_proxy.enable_bind = enable_bind;
    config.udp_proxy.bind_max_contexts = bind_max_contexts;
    config.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    config.udp_proxy.deny_targets.clear();
    config.observability.listen_addr = Some(ephemeral_addr());
    (dir, cert, key_path, config)
}

fn send_udp_request(
    client: &mut Client,
    path: &str,
    connect_udp_bind: Option<&[u8]>,
    capsule_protocol: Option<&[u8]>,
    authorization: Option<&str>,
) -> anyhow::Result<u64> {
    let mut headers = vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"connect-udp"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", b"localhost"),
        quiche::h3::Header::new(b":path", path.as_bytes()),
    ];
    if let Some(auth) = authorization {
        headers.push(quiche::h3::Header::new(
            b"proxy-authorization",
            auth.as_bytes(),
        ));
    }
    if let Some(value) = connect_udp_bind {
        headers.push(quiche::h3::Header::new(b"connect-udp-bind", value));
    }
    if let Some(value) = capsule_protocol {
        headers.push(quiche::h3::Header::new(b"capsule-protocol", value));
    }
    let stream = client
        .h3
        .as_mut()
        .unwrap()
        .send_request(&mut client.quic, &headers, false)?;
    client.flush()?;
    Ok(stream)
}

fn header_values<'a>(headers: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Vec<&'a [u8]> {
    headers
        .iter()
        .filter(|(k, _)| k.as_slice() == name)
        .map(|(_, v)| v.as_slice())
        .collect()
}

fn send_body_all(client: &mut Client, stream_id: u64, mut bytes: &[u8], fin: bool) {
    let deadline = Instant::now() + REDIRECT_TIMEOUT;
    if bytes.is_empty() && fin {
        client
            .h3
            .as_mut()
            .unwrap()
            .send_body(&mut client.quic, stream_id, &[], true)
            .unwrap();
        client.flush().unwrap();
        return;
    }
    while !bytes.is_empty() {
        let is_last = fin && bytes.len() <= 16_384;
        match client
            .h3
            .as_mut()
            .unwrap()
            .send_body(&mut client.quic, stream_id, bytes, is_last)
        {
            Ok(0) | Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                assert!(Instant::now() < deadline, "H3 send_body timed out");
                client.drive().unwrap();
            }
            Ok(written) => bytes = &bytes[written..],
            Err(err) => panic!("H3 send_body failed: {err}"),
        }
        client.flush().unwrap();
    }
}

fn send_native_bound_dgram(
    client: &mut Client,
    stream_id: u64,
    context_id: u64,
    peer: Option<SocketAddr>,
    payload: &[u8],
) {
    let mut wire = [0u8; 2048];
    let qlen = masque::varint::encode(stream_id / 4, &mut wire).unwrap();
    let mut cursor = &mut wire[qlen..];
    encode_bound_datagram_payload(context_id, peer, payload, &mut cursor).unwrap();
    let total = 2048 - cursor.len();
    client.quic.dgram_send(&wire[..total]).unwrap();
    client.flush().unwrap();
}

#[derive(Debug, PartialEq, Eq)]
struct ReceivedNativeDgram {
    stream_id: u64,
    context_id: u64,
    peer: Option<SocketAddr>,
    payload: Vec<u8>,
}

fn recv_native_bound_dgram(
    client: &mut Client,
    uncompressed_contexts: &[u64],
    timeout: Duration,
) -> Option<ReceivedNativeDgram> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        match client.quic.dgram_recv(&mut buf) {
            Ok(len) => {
                let dgram = datagram::decode_ref(&buf[..len]).unwrap();
                if uncompressed_contexts.contains(&dgram.context_id) {
                    let (peer, payload) = decode_uncompressed_payload(dgram.payload).unwrap();
                    return Some(ReceivedNativeDgram {
                        stream_id: dgram.stream_id,
                        context_id: dgram.context_id,
                        peer: Some(peer),
                        payload: payload.to_vec(),
                    });
                }
                return Some(ReceivedNativeDgram {
                    stream_id: dgram.stream_id,
                    context_id: dgram.context_id,
                    peer: None,
                    payload: dgram.payload.to_vec(),
                });
            }
            Err(quiche::Error::Done) => {
                let _ = client.drive();
            }
            Err(err) => panic!("dgram_recv failed: {err}"),
        }
    }
    None
}

fn wait_for_metric_at_least(observability: SocketAddr, metric: &str, expected: u64) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let scraped = scrape_metrics(observability);
        if metric_total(&scraped, metric) >= expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {metric} >= {expected}:\n{scraped}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_h3_finish(client: &mut Client, stream_id: u64) -> Vec<CapsuleFrame> {
    let deadline = Instant::now() + REDIRECT_TIMEOUT;
    let mut decoder = CapsuleDecoder::new();
    let mut frames = Vec::new();
    let mut buf = [0u8; 4096];
    let mut finished = false;
    while Instant::now() < deadline && !finished {
        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok((sid, quiche::h3::Event::Finished)) if sid == stream_id => {
                    finished = true;
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(err) => panic!("H3 poll failed: {err}"),
            }
        }
        loop {
            match client
                .h3
                .as_mut()
                .unwrap()
                .recv_body(&mut client.quic, stream_id, &mut buf)
            {
                Ok(len) => match decoder.decode(&buf[..len]) {
                    Ok(mut chunk) => frames.append(&mut chunk),
                    Err(DecodeError::Incomplete) => {}
                    Err(err) => panic!("capsule decode failed: {err:?}"),
                },
                Err(quiche::h3::Error::Done) => break,
                Err(err) => panic!("recv_body failed: {err}"),
            }
        }
        if !finished {
            client.drive().unwrap();
        }
    }
    assert!(finished, "stream {stream_id} did not finish");
    assert_eq!(decoder.buffered(), 0);
    frames
}

#[test]
fn http3_udp_bind_wildcard_uncompressed_and_compressed_multiplexing() {
    let (_dir, _cert, _key, config) = bound_server_config(true, 2);
    let server = spawn_server_with_observability(config);
    let obs = server.observability().unwrap();

    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_c = UdpSocket::bind(ephemeral_addr()).unwrap();
    for sock in [&peer_a, &peer_b, &peer_c] {
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();
    let addr_c = peer_c.local_addr().unwrap();

    let mut client = Client::connect_anonymous(server.addr()).unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    client.init_h3().unwrap();

    let stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
    assert_eq!(header_values(&headers, b":status"), [b"200"]);
    assert_eq!(header_values(&headers, b"connect-udp-bind"), [b"?1"]);
    assert_eq!(header_values(&headers, b"capsule-protocol"), [b"?1"]);
    let public_raw = header_values(&headers, b"proxy-public-address");
    assert_eq!(public_raw.len(), 1);
    let public_addrs = parse_proxy_public_address(std::str::from_utf8(public_raw[0]).unwrap())
        .expect("valid proxy-public-address");
    let proxy_addr = public_addrs[0];
    assert_ne!(proxy_addr.port(), 0);

    // Unsolicited datagram before registering any context must drop cleanly and count.
    peer_a.send_to(b"early-drop", proxy_addr).unwrap();
    assert!(recv_native_bound_dgram(&mut client, &[2], Duration::from_millis(250)).is_none());
    wait_for_metric_at_least(obs, "masque_udp_bind_no_context_drops_total{", 1);

    // Register Context ID 2 (Uncompressed).
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: CompressionTarget::Uncompressed,
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.capsules(stream, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(2)]
    );

    // Uncompressed multi-peer egress shares the same bound proxy socket.
    send_native_bound_dgram(&mut client, stream, 2, Some(addr_a), b"hello-a");
    send_native_bound_dgram(&mut client, stream, 2, Some(addr_b), b"hello-b");
    let mut rbuf = [0u8; 64];
    let (len_a, from_a) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..len_a], b"hello-a");
    let (len_b, from_b) = peer_b.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..len_b], b"hello-b");
    assert_eq!(from_a, from_b);
    assert_eq!(from_a, proxy_addr);

    // Replies from peer_a, peer_b, and unsolicited peer_c all arrive uncompressed on Context ID 2.
    peer_a.send_to(b"reply-a", from_a).unwrap();
    peer_b.send_to(b"reply-b", from_b).unwrap();
    peer_c.send_to(b"unsol-c", from_a).unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let pkt = recv_native_bound_dgram(&mut client, &[2], REDIRECT_TIMEOUT)
            .expect("expected uncompressed inbound datagram");
        assert_eq!(pkt.stream_id, stream);
        assert_eq!(pkt.context_id, 2);
        seen.push((pkt.peer.unwrap(), pkt.payload));
    }
    assert!(seen.contains(&(addr_a, b"reply-a".to_vec())));
    assert!(seen.contains(&(addr_b, b"reply-b".to_vec())));
    assert!(seen.contains(&(addr_c, b"unsol-c".to_vec())));

    // Assign compressed Context ID 4 -> peer_a: takes ingress precedence over Context ID 2.
    wire.clear();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.capsules(stream, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(4)]
    );

    send_native_bound_dgram(&mut client, stream, 4, None, b"comp-a");
    let (len_ca, _) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..len_ca], b"comp-a");
    peer_a.send_to(b"comp-reply", from_a).unwrap();
    let comp_pkt = recv_native_bound_dgram(&mut client, &[2], REDIRECT_TIMEOUT).unwrap();
    assert_eq!(comp_pkt.context_id, 4);
    assert_eq!(comp_pkt.peer, None);
    assert_eq!(comp_pkt.payload, b"comp-reply");

    // Close Context ID 4 and reclaim slot with Context ID 6 -> peer_b (with bind_max_contexts = 2).
    // COMPRESSION_ACK(6) acts as an ordered causal barrier proving CID 4 was closed first.
    wire.clear();
    encoder::encode(&CapsuleFrame::CompressionClose(4), &mut wire);
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 6,
            target: compression_target(addr_b),
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.capsules(stream, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(6)]
    );
    peer_a.send_to(b"after-close", from_a).unwrap();
    let fallback_pkt = recv_native_bound_dgram(&mut client, &[2], REDIRECT_TIMEOUT).unwrap();
    assert_eq!(fallback_pkt.context_id, 2);
    assert_eq!(fallback_pkt.peer, Some(addr_a));
    assert_eq!(fallback_pkt.payload, b"after-close");

    // Re-using closed Context ID 4 must abort the stream with H3_MESSAGE_ERROR.
    wire.clear();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: CompressionTarget::Uncompressed,
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.stream_reset(stream),
        quiche::h3::WireErrorCode::MessageError as u64
    );
}

#[test]
fn http3_udp_bind_concrete_target_fallback_and_request_gating() {
    let target_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let target_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    target_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    target_b
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let addr_a = target_a.local_addr().unwrap();
    let addr_b = target_b.local_addr().unwrap();
    let concrete_path = format!("/.well-known/masque/udp/{}/{}/", addr_a.ip(), addr_a.port());

    // 1. enable_bind = true: concrete target + Connect-UDP-Bind enters bound mode (CID 0 + CID 2).
    {
        let (_dir, _cert, _key, config) = bound_server_config(true, 8);
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let stream =
            send_udp_request(&mut client, &concrete_path, Some(b"?1"), Some(b"?1"), None).unwrap();
        let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
        assert_eq!(header_values(&headers, b":status"), [b"200"]);
        assert_eq!(header_values(&headers, b"connect-udp-bind"), [b"?1"]);
        assert_eq!(header_values(&headers, b"proxy-public-address").len(), 1);

        // Context ID 0 goes to target_a; Context ID 2 compresses target_b.
        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_b),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionAck(2)]
        );

        let framed_c0 = DatagramHeader::new(stream).unwrap().encode(b"c0-msg");
        client.quic.dgram_send(&framed_c0).unwrap();
        client.flush().unwrap();
        let mut rbuf = [0u8; 64];
        let (len_a, from_a) = target_a.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..len_a], b"c0-msg");
        target_a.send_to(b"c0-ack", from_a).unwrap();
        let pkt_a = recv_native_bound_dgram(&mut client, &[], REDIRECT_TIMEOUT).unwrap();
        assert_eq!(pkt_a.context_id, 0);
        assert_eq!(pkt_a.payload, b"c0-ack");

        send_native_bound_dgram(&mut client, stream, 2, None, b"c2-msg");
        let (len_b, from_b) = target_b.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..len_b], b"c2-msg");
        assert_eq!(from_a, from_b);
        target_b.send_to(b"c2-ack", from_b).unwrap();
        let pkt_b = recv_native_bound_dgram(&mut client, &[], REDIRECT_TIMEOUT).unwrap();
        assert_eq!(pkt_b.context_id, 2);
        assert_eq!(pkt_b.payload, b"c2-ack");

        // Invalid request shapes on enable_bind = true.
        for bad_path in [
            "/.well-known/masque/udp/*/*/",
            "/.well-known/masque/udp/*/443/",
            "/.well-known/masque/udp/127.0.0.1/*/",
        ] {
            let bind_hdr = if bad_path == "/.well-known/masque/udp/*/*/" {
                None
            } else {
                Some(b"?1".as_slice())
            };
            let s = send_udp_request(&mut client, bad_path, bind_hdr, Some(b"?1"), None).unwrap();
            assert_eq!(client.response_status(s, REDIRECT_TIMEOUT).unwrap(), 400);
        }

        // Duplicate or invalid Connect-UDP-Bind headers on a concrete target are treated
        // as omitted per draft-ietf-masque-connect-udp-listen §6 (200 plain RFC 9298).
        let bad_val =
            send_udp_request(&mut client, &concrete_path, Some(b"yes"), Some(b"?1"), None).unwrap();
        let bad_headers = client.response_headers(bad_val, REDIRECT_TIMEOUT).unwrap();
        assert_eq!(header_values(&bad_headers, b":status"), [b"200"]);
        assert!(header_values(&bad_headers, b"connect-udp-bind").is_empty());
        assert!(header_values(&bad_headers, b"proxy-public-address").is_empty());

        let dup_headers = [
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", b"connect-udp"),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", concrete_path.as_bytes()),
            quiche::h3::Header::new(b"connect-udp-bind", b"?1"),
            quiche::h3::Header::new(b"connect-udp-bind", b"?1"),
        ];
        let dup_stream = client
            .h3
            .as_mut()
            .unwrap()
            .send_request(&mut client.quic, &dup_headers, false)
            .unwrap();
        client.flush().unwrap();
        let dup_resp = client
            .response_headers(dup_stream, REDIRECT_TIMEOUT)
            .unwrap();
        assert_eq!(header_values(&dup_resp, b":status"), [b"200"]);
        assert!(header_values(&dup_resp, b"connect-udp-bind").is_empty());
        assert!(header_values(&dup_resp, b"proxy-public-address").is_empty());
        let dup_c0 = DatagramHeader::new(dup_stream)
            .unwrap()
            .encode(b"dup-plain");
        client.quic.dgram_send(&dup_c0).unwrap();
        client.flush().unwrap();
        let mut dup_buf = [0u8; 64];
        let (dn, dfrom) = target_a.recv_from(&mut dup_buf).unwrap();
        assert_eq!(&dup_buf[..dn], b"dup-plain");
        target_a.send_to(b"dup-pong", dfrom).unwrap();
        let dup_pong = recv_native_bound_dgram(&mut client, &[], REDIRECT_TIMEOUT).unwrap();
        assert_eq!(dup_pong.stream_id, dup_stream);
        assert_eq!(dup_pong.payload, b"dup-pong");

        // Duplicate or invalid Connect-UDP-Bind on wildcard */* still fails with 400.
        let wildcard_invalid = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"yes"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client
                .response_status(wildcard_invalid, REDIRECT_TIMEOUT)
                .unwrap(),
            400
        );
    }

    // 2. enable_bind = false: concrete (including valid/duplicate/non-boolean header)
    // falls back cleanly to plain RFC 9298; */* returns 501.
    {
        let (_dir, _cert, _key, config) = bound_server_config(false, 8);
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        for bind_values in [
            vec![b"?1".as_slice()],
            vec![b"yes".as_slice()],
            vec![b"?1".as_slice(), b"?1".as_slice()],
        ] {
            let mut req_headers = vec![
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":protocol", b"connect-udp"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"localhost"),
                quiche::h3::Header::new(b":path", concrete_path.as_bytes()),
                quiche::h3::Header::new(b"capsule-protocol", b"?1"),
            ];
            for val in bind_values {
                req_headers.push(quiche::h3::Header::new(b"connect-udp-bind", val));
            }
            let stream = client
                .h3
                .as_mut()
                .unwrap()
                .send_request(&mut client.quic, &req_headers, false)
                .unwrap();
            client.flush().unwrap();
            let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
            assert_eq!(header_values(&headers, b":status"), [b"200"]);
            assert!(header_values(&headers, b"connect-udp-bind").is_empty());
            assert!(header_values(&headers, b"proxy-public-address").is_empty());

            let framed = DatagramHeader::new(stream).unwrap().encode(b"plain-9298");
            client.quic.dgram_send(&framed).unwrap();
            client.flush().unwrap();
            let mut rbuf = [0u8; 64];
            let (len, from) = target_a.recv_from(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..len], b"plain-9298");
            target_a.send_to(b"plain-ok", from).unwrap();
            let pkt = recv_native_bound_dgram(&mut client, &[], REDIRECT_TIMEOUT).unwrap();
            assert_eq!(pkt.stream_id, stream);
            assert_eq!(pkt.payload, b"plain-ok");
        }

        let unimpl = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client.response_status(unimpl, REDIRECT_TIMEOUT).unwrap(),
            501
        );
    }

    // 3. Basic auth enabled: unauthenticated */* with Connect-UDP-Bind returns stealth 404.
    {
        let (_dir, _cert, _key, mut config) = bound_server_config(true, 8);
        config.listeners[0].auth.enabled = true;
        config.listeners[0].auth.mode = AuthMode::Basic;
        config.listeners[0].auth.username = "alice".into();
        config.listeners[0].auth.password_hash = masque::auth::hash_password(b"secret").unwrap();
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let unauth = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client.response_status(unauth, REDIRECT_TIMEOUT).unwrap(),
            404
        );
    }
}

#[test]
fn http3_udp_bind_policy_capacity_pipelining_and_protocol_aborts() {
    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_c = UdpSocket::bind(ephemeral_addr()).unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();
    let addr_c = peer_c.local_addr().unwrap();

    // Part A: Policy drops (port + CIDR) and bind_max_contexts = 2 overflow.
    {
        let (_dir, _cert, _key, mut config) = bound_server_config(true, 2);
        config.listeners[0].udp_targets = Some(TargetRestrictionSection {
            allow_targets: None,
            deny_targets: Vec::new(),
            allow_ports: Some(vec![addr_a.port(), addr_c.port()]),
        });
        let server = spawn_server_with_observability(config);
        let obs = server.observability().unwrap();
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let stream = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
        assert_eq!(header_values(&headers, b":status"), [b"200"]);
        let proxy_addr = parse_proxy_public_address(
            std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
        )
        .unwrap()[0];

        // Port-denied ASSIGN (peer_b) -> COMPRESSION_CLOSE, stream stays open, metric++
        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_b),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionClose(2)]
        );
        wait_for_metric_at_least(obs, "masque_udp_bind_policy_drops_total{", 1);

        // Active Context ID 4 (Uncompressed) + Context ID 6 (peer_a) fill bind_max_contexts = 2.
        wire.clear();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 4,
                target: CompressionTarget::Uncompressed,
            }),
            &mut wire,
        );
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 6,
                target: compression_target(addr_a),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 2, REDIRECT_TIMEOUT),
            [
                CapsuleFrame::CompressionAck(4),
                CapsuleFrame::CompressionAck(6)
            ]
        );

        // Uncompressed egress to CIDR-denied 192.0.2.1:9999 -> dropped & counted.
        let cidr_denied: SocketAddr = "192.0.2.1:9999".parse().unwrap();
        send_native_bound_dgram(&mut client, stream, 4, Some(cidr_denied), b"blocked");
        wait_for_metric_at_least(obs, "masque_udp_bind_policy_drops_total{", 2);

        // Unsolicited ingress from port-denied peer_b -> dropped & counted.
        peer_b.send_to(b"denied-in", proxy_addr).unwrap();
        assert!(recv_native_bound_dgram(&mut client, &[4], Duration::from_millis(250)).is_none());
        wait_for_metric_at_least(obs, "masque_udp_bind_policy_drops_total{", 3);

        // 3rd active context exceeds bind_max_contexts = 2 -> COMPRESSION_CLOSE, existing work.
        wire.clear();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 8,
                target: compression_target(addr_c),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionClose(8)]
        );
        send_native_bound_dgram(&mut client, stream, 6, None, b"still-ok");
        let mut rbuf = [0u8; 64];
        let (n, _) = peer_a.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"still-ok");
    }

    // Part B: >64 pipelined ASSIGNs + protocol aborts with sibling stream survival.
    {
        let (_dir, _cert, _key, config) = bound_server_config(true, 128);
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let healthy = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client.response_status(healthy, REDIRECT_TIMEOUT).unwrap(),
            200
        );

        let mut wire = Vec::new();
        for i in 1..=70u64 {
            let cid = i * 2;
            let target = if i == 1 {
                addr_a
            } else {
                let mut port = 20_000u16 + i as u16;
                if port == addr_a.port() {
                    port = 40_000;
                }
                SocketAddr::from(([127, 0, 0, 1], port))
            };
            encoder::encode(
                &CapsuleFrame::CompressionAssign(CompressionAssign {
                    context_id: cid,
                    target: compression_target(target),
                }),
                &mut wire,
            );
        }
        send_body_all(&mut client, healthy, &wire, false);
        let acks = client.capsules(healthy, 70, REDIRECT_TIMEOUT);
        assert_eq!(acks.len(), 70);
        for (idx, frame) in acks.iter().enumerate() {
            assert_eq!(*frame, CapsuleFrame::CompressionAck(((idx + 1) as u64) * 2));
        }

        // Abort 1: Context ID 0 datagram on active wildcard stream -> H3_DATAGRAM_ERROR.
        let bad_active = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client
                .response_status(bad_active, REDIRECT_TIMEOUT)
                .unwrap(),
            200
        );
        let c0 = DatagramHeader::new(bad_active).unwrap().encode(b"illegal");
        client.quic.dgram_send(&c0).unwrap();
        client.flush().unwrap();
        assert_eq!(client.stream_reset(bad_active), datagram::H3_DATAGRAM_ERROR);

        // Abort 2: Early Context ID 0 datagram while wildcard setup is pending.
        let bad_early = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        let early_c0 = DatagramHeader::new(bad_early)
            .unwrap()
            .encode(b"early-illegal");
        client.quic.dgram_send(&early_c0).unwrap();
        client.flush().unwrap();
        assert_eq!(client.stream_reset(bad_early), datagram::H3_DATAGRAM_ERROR);

        // Abort 3: Odd client Context ID in COMPRESSION_ASSIGN -> MessageError.
        let bad_odd = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        assert_eq!(
            client.response_status(bad_odd, REDIRECT_TIMEOUT).unwrap(),
            200
        );
        let mut odd_wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 1,
                target: CompressionTarget::Uncompressed,
            }),
            &mut odd_wire,
        );
        send_body_all(&mut client, bad_odd, &odd_wire, false);
        assert_eq!(
            client.stream_reset(bad_odd),
            quiche::h3::WireErrorCode::MessageError as u64
        );

        // Healthy sibling survived all three aborts.
        send_native_bound_dgram(&mut client, healthy, 2, None, b"sibling-ok");
        let mut rbuf = [0u8; 64];
        let (n, _) = peer_a.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"sibling-ok");
    }
}

#[test]
fn http3_udp_bind_capsule_fallback_wire_order_and_fin_drain() {
    let (_dir, _cert, _key, config) = bound_server_config(true, 8);
    let server = spawn_server_with_observability(config);
    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    peer_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let addr_a = peer_a.local_addr().unwrap();

    let mut client = Client::connect_with_transport(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        262_144,
    )
    .unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    client.init_h3().unwrap();

    // 1. Single-chunk [ASSIGN(2)][DATAGRAM(2, payload)][CLOSE(2)] preserves wire order.
    let stream1 = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    assert_eq!(
        client.response_status(stream1, REDIRECT_TIMEOUT).unwrap(),
        200
    );

    let mut chunk = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut chunk,
    );
    let mut dgram_payload = Vec::new();
    wire_udp_bind::encode_bound_datagram_payload(2, None, b"capsule-ordered", &mut dgram_payload)
        .unwrap();
    encoder::encode_datagram(&dgram_payload, &mut chunk);
    encoder::encode(&CapsuleFrame::CompressionClose(2), &mut chunk);
    send_body_all(&mut client, stream1, &chunk, false);

    let mut rbuf = [0u8; 64];
    let (n, _) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"capsule-ordered");
    assert_eq!(
        client.capsules(stream1, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(2)]
    );

    // Prove COMPRESSION_CLOSE(2) took effect before subsequent capsules:
    // DATAGRAM(2) is dropped and assigning CID 4 to addr_a succeeds with ACK(4).
    chunk.clear();
    dgram_payload.clear();
    wire_udp_bind::encode_bound_datagram_payload(
        2,
        None,
        b"dropped-after-close",
        &mut dgram_payload,
    )
    .unwrap();
    encoder::encode_datagram(&dgram_payload, &mut chunk);
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_a),
        }),
        &mut chunk,
    );
    dgram_payload.clear();
    wire_udp_bind::encode_bound_datagram_payload(4, None, b"cid4-live", &mut dgram_payload)
        .unwrap();
    encoder::encode_datagram(&dgram_payload, &mut chunk);
    send_body_all(&mut client, stream1, &chunk, false);
    assert_eq!(
        client.capsules(stream1, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(4)]
    );
    let (n, _) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"cid4-live");

    // 2. ASSIGN with fin=true drains COMPRESSION_ACK before server closes stream.
    let stream2 = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    assert_eq!(
        client.response_status(stream2, REDIRECT_TIMEOUT).unwrap(),
        200
    );
    let mut assign_only = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut assign_only,
    );
    send_body_all(&mut client, stream2, &assign_only, true);
    let drained = wait_for_h3_finish(&mut client, stream2);
    assert_eq!(drained, [CapsuleFrame::CompressionAck(2)]);
}

#[test]
fn http3_udp_bind_account_narrowing_quota_and_revocation() {
    let dir = TempDir::new("h3-udp-bind-accounts");
    let key = p256_key();
    let (cert, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    peer_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();

    let hash_a = masque::auth::hash_password(b"alice-secret").unwrap();
    let hash_b = masque::auth::hash_password(b"bob-secret").unwrap();

    let make_config = |alice_enabled: bool| {
        let mut config = ServerConfig::default();
        config.tls.cert_path = cert.clone();
        config.tls.key_path = key_path.clone();
        config.listeners[0].listen_addr = ephemeral_addr();
        config.listeners[0].shards = 1;
        config.listeners[0].auth.enabled = true;
        config.listeners[0].auth.mode = AuthMode::Basic;
        config.listeners[0].auth.users = vec![
            BasicUser {
                username: "alice".into(),
                password_hash: hash_a.clone(),
                enabled: alice_enabled,
                max_tunnels: Some(1),
                udp_targets: Some(TargetRestrictionSection {
                    allow_targets: None,
                    deny_targets: Vec::new(),
                    allow_ports: Some(vec![addr_a.port()]),
                }),
                ip_targets: Some(IpTargetRestrictionSection::default()),
                ..BasicUser::default()
            },
            BasicUser {
                username: "bob".into(),
                password_hash: hash_b.clone(),
                enabled: true,
                max_tunnels: Some(2),
                ..BasicUser::default()
            },
        ];
        config.tcp_proxy.enabled = false;
        config.ip_proxy.enabled = false;
        config.udp_proxy.enabled = true;
        config.udp_proxy.enable_bind = true;
        config.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
        config.udp_proxy.deny_targets.clear();
        config
    };

    let initial = make_config(true);
    let config_path = dir.path().join("masque.toml");
    std::fs::write(&config_path, toml::to_string(&initial).unwrap()).unwrap();
    let server = spawn_reloadable_server(initial, config_path.clone());

    let auth_alice = format!("Basic {}", STANDARD.encode("alice:alice-secret"));
    let auth_bob = format!("Basic {}", STANDARD.encode("bob:bob-secret"));

    let mut client = Client::connect_anonymous(server.addr()).unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    client.init_h3().unwrap();

    // Alice opens 1 bound tunnel; 2nd exceeds max_tunnels = 1 -> 503.
    let alice_stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        Some(&auth_alice),
    )
    .unwrap();
    assert_eq!(
        client
            .response_status(alice_stream, REDIRECT_TIMEOUT)
            .unwrap(),
        200
    );
    let alice_over = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        Some(&auth_alice),
    )
    .unwrap();
    assert_eq!(
        client
            .response_status(alice_over, REDIRECT_TIMEOUT)
            .unwrap(),
        503
    );

    // Alice reaches peer_a (allowed port), while peer_b gets COMPRESSION_CLOSE.
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_b),
        }),
        &mut wire,
    );
    send_body_all(&mut client, alice_stream, &wire, false);
    assert_eq!(
        client.capsules(alice_stream, 2, REDIRECT_TIMEOUT),
        [
            CapsuleFrame::CompressionAck(2),
            CapsuleFrame::CompressionClose(4)
        ]
    );

    // Bob opens a sibling bound tunnel.
    let bob_stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        Some(&auth_bob),
    )
    .unwrap();
    assert_eq!(
        client
            .response_status(bob_stream, REDIRECT_TIMEOUT)
            .unwrap(),
        200
    );
    wire.clear();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    send_body_all(&mut client, bob_stream, &wire, false);
    assert_eq!(
        client.capsules(bob_stream, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(2)]
    );

    // SIGHUP disables Alice; Alice's stream terminates promptly while Bob continues echoing.
    let tmp_path = dir.path().join("masque.toml.next");
    std::fs::write(&tmp_path, toml::to_string(&make_config(false)).unwrap()).unwrap();
    std::fs::rename(&tmp_path, &config_path).unwrap();
    raise_sighup();

    let reset_code = client.stream_reset(alice_stream);
    assert_eq!(
        reset_code,
        quiche::h3::WireErrorCode::RequestCancelled as u64
    );

    send_native_bound_dgram(&mut client, bob_stream, 2, None, b"bob-alive");
    let mut rbuf = [0u8; 64];
    let (n, from) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"bob-alive");
    peer_a.send_to(b"bob-echo", from).unwrap();
    let echo = recv_native_bound_dgram(&mut client, &[], REDIRECT_TIMEOUT).unwrap();
    assert_eq!(echo.stream_id, bob_stream);
    assert_eq!(echo.payload, b"bob-echo");
}

#[cfg(target_os = "linux")]
#[test]
fn http3_udp_bind_io_uring_roundtrip_and_policy_drop() {
    let (_dir, _cert, _key, mut config) = bound_server_config(true, 4);
    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    peer_a
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();
    config.quic.enable_io_uring = true;
    config.listeners[0].udp_targets = Some(TargetRestrictionSection {
        allow_targets: None,
        deny_targets: Vec::new(),
        allow_ports: Some(vec![addr_a.port()]),
    });

    let server = spawn_server_with_observability(config);
    let obs = server.observability().unwrap();
    let mut client = Client::connect_anonymous(server.addr()).unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    assert!(
        metric_total(&scrape_metrics(obs), "masque_quic_io_uring_shards{") >= 1,
        "expected io_uring shard active"
    );
    client.init_h3().unwrap();

    let stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    assert_eq!(
        client.response_status(stream, REDIRECT_TIMEOUT).unwrap(),
        200
    );

    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: CompressionTarget::Uncompressed,
        }),
        &mut wire,
    );
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 6,
            target: compression_target(addr_b),
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.capsules(stream, 3, REDIRECT_TIMEOUT),
        [
            CapsuleFrame::CompressionAck(2),
            CapsuleFrame::CompressionAck(4),
            CapsuleFrame::CompressionClose(6),
        ]
    );
    wait_for_metric_at_least(obs, "masque_udp_bind_policy_drops_total{", 1);

    send_native_bound_dgram(&mut client, stream, 2, Some(addr_a), b"uring-uncomp");
    let mut rbuf = [0u8; 64];
    let (n1, from1) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n1], b"uring-uncomp");
    peer_a.send_to(b"uring-comp-in", from1).unwrap();
    let pkt1 = recv_native_bound_dgram(&mut client, &[2], REDIRECT_TIMEOUT).unwrap();
    assert_eq!(pkt1.context_id, 4);
    assert_eq!(pkt1.payload, b"uring-comp-in");

    send_native_bound_dgram(&mut client, stream, 4, None, b"uring-comp-out");
    let (n2, _) = peer_a.recv_from(&mut rbuf).unwrap();
    assert_eq!(&rbuf[..n2], b"uring-comp-out");
}

#[test]
fn http3_udp_bind_close_purges_queued_datagrams_under_backpressure() {
    let (_dir, _cert, _key, config) = bound_server_config(true, 8);
    let server = spawn_server_with_observability(config);
    let peer_a = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_b = UdpSocket::bind(ephemeral_addr()).unwrap();
    let peer_c = UdpSocket::bind(ephemeral_addr()).unwrap();
    for sock in [&peer_a, &peer_b, &peer_c] {
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    }
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();
    let addr_c = peer_c.local_addr().unwrap();

    // Use capsule fallback and a 4096-byte response stream flow-control window.
    let mut client = Client::connect_with_windows(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        4096,
        1_048_576,
    )
    .unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    client.init_h3().unwrap();

    let stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
    assert_eq!(header_values(&headers, b":status"), [b"200"]);
    let proxy_addr = parse_proxy_public_address(
        std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
    )
    .unwrap()[0];

    let mut wire = Vec::new();
    for (cid, addr) in [(2u64, addr_a), (4u64, addr_b)] {
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: cid,
                target: compression_target(addr),
            }),
            &mut wire,
        );
    }
    send_body_all(&mut client, stream, &wire, false);
    assert_eq!(
        client.capsules(stream, 2, REDIRECT_TIMEOUT),
        [
            CapsuleFrame::CompressionAck(2),
            CapsuleFrame::CompressionAck(4)
        ]
    );

    // Burst 24 x 1000B packets from peer_a while NOT polling h3.recv_body() so the
    // 4096-byte response window backpressures queued CID 2 capsules on the server.
    let big_payload = vec![0x2au8; 1000];
    for _ in 0..24 {
        peer_a.send_to(&big_payload, proxy_addr).unwrap();
    }
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(10));
        client.drive().unwrap();
    }

    // Close CID 2 and immediately assign CID 6 -> peer_c as an ordered causal barrier.
    wire.clear();
    encoder::encode(&CapsuleFrame::CompressionClose(2), &mut wire);
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 6,
            target: compression_target(addr_c),
        }),
        &mut wire,
    );
    send_body_all(&mut client, stream, &wire, false);

    // Now drain H3 response body until COMPRESSION_ACK(6) arrives; check count & framing.
    let mut decoder = CapsuleDecoder::new();
    let mut buf = [0u8; 4096];
    let mut cid2_before_ack = 0usize;
    let mut saw_ack6 = false;
    let deadline = Instant::now() + REDIRECT_TIMEOUT;
    while Instant::now() < deadline && !saw_ack6 {
        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(err) => panic!("H3 poll failed: {err}"),
            }
        }
        loop {
            match client
                .h3
                .as_mut()
                .unwrap()
                .recv_body(&mut client.quic, stream, &mut buf)
            {
                Ok(len) => {
                    for frame in decoder.decode(&buf[..len]).unwrap() {
                        match frame {
                            CapsuleFrame::CompressionAck(6) => saw_ack6 = true,
                            CapsuleFrame::Datagram(raw) => {
                                let (cid, _) = masque::varint::decode(&raw).unwrap();
                                assert_eq!(cid, 2);
                                cid2_before_ack += 1;
                            }
                            other => panic!("unexpected frame: {other:?}"),
                        }
                    }
                }
                Err(quiche::h3::Error::Done) => break,
                Err(err) => panic!("recv_body failed: {err}"),
            }
        }
        if !saw_ack6 {
            client.drive().unwrap();
        }
    }
    assert!(saw_ack6, "did not observe COMPRESSION_ACK(6) barrier");
    assert!(
        cid2_before_ack < 12,
        "expected queued CID 2 capsules purged under backpressure, still got {cid2_before_ack}/24"
    );
    assert_eq!(decoder.buffered(), 0);

    // Verify no stale CID 2 datagrams remain and sibling CID 4 still works.
    peer_b.send_to(b"cid4-alive", proxy_addr).unwrap();
    let frames = client.capsules(stream, 1, REDIRECT_TIMEOUT);
    let CapsuleFrame::Datagram(raw) = &frames[0] else {
        panic!("expected Datagram capsule, got {frames:?}");
    };
    let (cid, clen) = masque::varint::decode(raw).unwrap();
    assert_eq!(cid, 4);
    assert_eq!(&raw[clen..], b"cid4-alive");
}

#[cfg(target_os = "linux")]
#[test]
fn http3_udp_bind_source_ip_matches_advertised_and_explicit_nat_binding() {
    use std::net::IpAddr;
    let peer = UdpSocket::bind(ephemeral_addr()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    // 1. Auto-selected listener 127.0.0.2 -> binds 127.0.0.2 and sends from 127.0.0.2.
    {
        let (_dir, _cert, _key, mut config) = bound_server_config(true, 4);
        config.listeners[0].listen_addr = SocketAddr::from(([127, 0, 0, 2], 0));
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let stream = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
        let proxy_addr = parse_proxy_public_address(
            std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
        )
        .unwrap()[0];
        assert_eq!(proxy_addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(peer_addr),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionAck(2)]
        );
        send_native_bound_dgram(&mut client, stream, 2, None, b"auto-src");
        let mut rbuf = [0u8; 64];
        let (n, from) = peer.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"auto-src");
        assert_eq!(from, proxy_addr);
    }

    // 2. Public override 127.0.0.2 on listener 127.0.0.1 -> binds 127.0.0.2 and sends from 127.0.0.2.
    {
        let (_dir, _cert, _key, mut config) = bound_server_config(true, 4);
        config.listeners[0].listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        config.udp_proxy.bind_public_addresses = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let stream = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
        let proxy_addr = parse_proxy_public_address(
            std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
        )
        .unwrap()[0];
        assert_eq!(proxy_addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(peer_addr),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionAck(2)]
        );
        send_native_bound_dgram(&mut client, stream, 2, None, b"pub-src");
        let mut rbuf = [0u8; 64];
        let (n, from) = peer.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"pub-src");
        assert_eq!(from, proxy_addr);
    }

    // 3. Explicit NAT: bind_public_addresses = [203.0.113.10], bind_local_addresses = [127.0.0.2].
    {
        let (_dir, _cert, _key, mut config) = bound_server_config(true, 4);
        config.listeners[0].listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        config.udp_proxy.bind_public_addresses = vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))];
        config.udp_proxy.bind_local_addresses = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        let server = spawn_server_with_observability(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(REDIRECT_TIMEOUT).unwrap();
        client.init_h3().unwrap();

        let stream = send_udp_request(
            &mut client,
            "/.well-known/masque/udp/*/*/",
            Some(b"?1"),
            Some(b"?1"),
            None,
        )
        .unwrap();
        let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
        let proxy_addr = parse_proxy_public_address(
            std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
        )
        .unwrap()[0];
        assert_eq!(proxy_addr.ip(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));

        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(peer_addr),
            }),
            &mut wire,
        );
        send_body_all(&mut client, stream, &wire, false);
        assert_eq!(
            client.capsules(stream, 1, REDIRECT_TIMEOUT),
            [CapsuleFrame::CompressionAck(2)]
        );
        send_native_bound_dgram(&mut client, stream, 2, None, b"nat-src");
        let mut rbuf = [0u8; 64];
        let (n, from) = peer.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"nat-src");
        assert_eq!(from, SocketAddr::from(([127, 0, 0, 2], proxy_addr.port())));
    }
}

#[test]
fn http3_udp_bind_ingress_burst_drains_across_slab_and_preserves_order() {
    let (_dir, _cert, _key, config) = bound_server_config(true, 4);
    let server = spawn_server_with_observability(config);
    let peer = UdpSocket::bind(ephemeral_addr()).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let peer_addr = peer.local_addr().unwrap();

    // Disable native HTTP/3 DATAGRAM so ingress uses ordered capsule fallback.
    let mut client = Client::connect_with_transport(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        262_144,
    )
    .unwrap();
    client.handshake(REDIRECT_TIMEOUT).unwrap();
    client.init_h3().unwrap();

    let stream = send_udp_request(
        &mut client,
        "/.well-known/masque/udp/*/*/",
        Some(b"?1"),
        Some(b"?1"),
        None,
    )
    .unwrap();
    let headers = client.response_headers(stream, REDIRECT_TIMEOUT).unwrap();
    assert_eq!(header_values(&headers, b":status"), [b"200".as_slice()]);
    let proxy_addr = parse_proxy_public_address(
        std::str::from_utf8(header_values(&headers, b"proxy-public-address")[0]).unwrap(),
    )
    .unwrap()[0];

    let mut assign = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(peer_addr),
        }),
        &mut assign,
    );
    send_body_all(&mut client, stream, &assign, false);
    assert_eq!(
        client.capsules(stream, 1, REDIRECT_TIMEOUT),
        [CapsuleFrame::CompressionAck(2)]
    );

    let recv_expected = |client: &mut Client, expected: &[Vec<u8>]| {
        let frames = client.capsules(stream, expected.len(), REDIRECT_TIMEOUT);
        assert_eq!(frames.len(), expected.len());
        for (idx, (frame, want)) in frames.iter().zip(expected.iter()).enumerate() {
            let CapsuleFrame::Datagram(raw) = frame else {
                panic!("frame {idx}: expected Datagram capsule, got {frame:?}");
            };
            let (cid, clen) = masque::varint::decode(raw).unwrap();
            assert_eq!(cid, 2, "frame {idx}");
            assert_eq!(&raw[clen..], want.as_slice(), "frame {idx}");
        }
    };

    // Phase 1: 48 x 200B single burst (9.6 KiB) exceeds MAX_BURST_PACKETS (32)
    // while staying within the H3 per-stream datagram capsule cap (64 - 8 = 56)
    // and default loopback socket receive buffers.
    let mut phase1 = Vec::with_capacity(48);
    for seq in 0u8..48 {
        let mut pkt = vec![seq.wrapping_mul(3).wrapping_add(1); 200];
        pkt[0] = 0x11;
        pkt[1] = seq;
        peer.send_to(&pkt, proxy_addr).unwrap();
        phase1.push(pkt);
    }
    recv_expected(&mut client, &phase1);

    // Phase 2: 4 waves x 16 x 1200B (76.8 KiB) rolls over INGRESS_SLAB_BYTES (64 KiB).
    let mut seq = 0u8;
    for _wave in 0..4 {
        let mut expected_wave = Vec::with_capacity(16);
        for _ in 0..16 {
            let mut pkt = vec![seq.wrapping_mul(5).wrapping_add(7); 1200];
            pkt[0] = 0x22;
            pkt[1] = seq;
            peer.send_to(&pkt, proxy_addr).unwrap();
            expected_wave.push(pkt);
            seq = seq.wrapping_add(1);
        }
        recv_expected(&mut client, &expected_wave);
    }
}
