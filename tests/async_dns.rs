//! End-to-end integration tests for the async DNS resolver across HTTP/3 and HTTP/2.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boring::asn1::Asn1Time;
use boring::bn::BigNum;
use boring::hash::MessageDigest;
use boring::pkey::{PKey, Private};
use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use boring::x509::{X509, X509NameBuilder};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use quiche::h3::NameValue as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use masque::capsule::decoder::CapsuleDecoder;
use masque::capsule::{CapsuleFrame, encoder};
use masque::config::{
    AuthMode, BasicUser, DnsIpStrategy, DnsMode, ListenerSection, ListenerTransport, ServerConfig,
};
use masque::datagram;
use masque::server::Server;

#[path = "support/mod.rs"]
mod support;

const TIMEOUT: Duration = Duration::from_secs(5);

type ZoneMap = HashMap<String, (Vec<Ipv4Addr>, Vec<Ipv6Addr>)>;

#[derive(Clone)]
struct DnsZone(Arc<ZoneMap>);

impl DnsZone {
    fn build_answer(&self, query: &[u8]) -> Vec<u8> {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let (qname, qtype, question_end) = parse_question(query);
        let question_slice = &query[12..question_end];

        let entry = self.0.get(&qname);
        let mut answers: Vec<Vec<u8>> = Vec::new();
        if let Some((v4s, v6s)) = entry {
            if qtype == 1 {
                for ip in v4s {
                    let mut rr = Vec::new();
                    rr.extend_from_slice(&0xC00C_u16.to_be_bytes());
                    rr.extend_from_slice(&1_u16.to_be_bytes());
                    rr.extend_from_slice(&1_u16.to_be_bytes());
                    rr.extend_from_slice(&30_u32.to_be_bytes());
                    rr.extend_from_slice(&4_u16.to_be_bytes());
                    rr.extend_from_slice(&ip.octets());
                    answers.push(rr);
                }
            } else if qtype == 28 {
                for ip in v6s {
                    let mut rr = Vec::new();
                    rr.extend_from_slice(&0xC00C_u16.to_be_bytes());
                    rr.extend_from_slice(&28_u16.to_be_bytes());
                    rr.extend_from_slice(&1_u16.to_be_bytes());
                    rr.extend_from_slice(&30_u32.to_be_bytes());
                    rr.extend_from_slice(&16_u16.to_be_bytes());
                    rr.extend_from_slice(&ip.octets());
                    answers.push(rr);
                }
            }
        }

        let rcode = if entry.is_some() { 0_u16 } else { 3_u16 };
        let flags = 0x8180_u16 | rcode;
        let mut resp = Vec::new();
        resp.extend_from_slice(&id.to_be_bytes());
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(question_slice);
        for rr in answers {
            resp.extend_from_slice(&rr);
        }
        resp
    }
}

fn parse_question(query: &[u8]) -> (String, u16, usize) {
    let mut pos = 12usize;
    let mut name = String::new();
    while pos < query.len() && query[pos] != 0 {
        let len = usize::from(query[pos]);
        pos += 1;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&query[pos..pos + len]).to_ascii_lowercase());
        pos += len;
    }
    pos += 1;
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    (name, qtype, pos + 4)
}

fn generate_dns_ca_and_leaf(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = support::p256_key();
    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name
        .append_entry_by_text("CN", "Async DNS E2E CA")
        .unwrap();
    let ca_name = ca_name.build();
    let mut ca_builder = X509::builder().unwrap();
    ca_builder.set_version(2).unwrap();
    ca_builder
        .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    ca_builder.set_subject_name(&ca_name).unwrap();
    ca_builder.set_issuer_name(&ca_name).unwrap();
    ca_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ca_builder
        .set_not_after(&Asn1Time::days_from_now(7).unwrap())
        .unwrap();
    ca_builder.set_pubkey(&ca_key).unwrap();
    ca_builder
        .append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca_builder
        .append_extension(&KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
        .unwrap();
    ca_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let ca_cert = ca_builder.build();

    let leaf_key: PKey<Private> = support::p256_key();
    let mut leaf_name = X509NameBuilder::new().unwrap();
    leaf_name
        .append_entry_by_text("CN", "resolver.example.test")
        .unwrap();
    let leaf_name = leaf_name.build();
    let mut leaf_builder = X509::builder().unwrap();
    leaf_builder.set_version(2).unwrap();
    leaf_builder
        .set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    leaf_builder.set_subject_name(&leaf_name).unwrap();
    leaf_builder.set_issuer_name(&ca_name).unwrap();
    leaf_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    leaf_builder
        .set_not_after(&Asn1Time::days_from_now(7).unwrap())
        .unwrap();
    leaf_builder.set_pubkey(&leaf_key).unwrap();
    let mut san = SubjectAlternativeName::new();
    san.dns("resolver.example.test");
    san.ip("127.0.0.1");
    let san_ext = san
        .build(&leaf_builder.x509v3_context(Some(&ca_cert), None))
        .unwrap();
    leaf_builder.append_extension(&san_ext).unwrap();
    leaf_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let leaf_cert = leaf_builder.build();

    let ca_path = dir.join("dns-ca.crt");
    let cert_path = dir.join("dns-server.crt");
    let key_path = dir.join("dns-server.key");
    std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&cert_path, leaf_cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, leaf_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    (ca_path, cert_path, key_path)
}

async fn spawn_udp_dns(zone: DnsZone) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let resp = zone.build_answer(&buf[..n]);
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    (addr, task)
}

async fn spawn_dot_dns(zone: DnsZone, cert: &Path, key: &Path) -> (SocketAddr, JoinHandle<()>) {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_certificate_chain_file(cert).unwrap();
    builder
        .set_private_key_file(key, boring::ssl::SslFiletype::PEM)
        .unwrap();
    let acceptor = Arc::new(builder.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = Arc::clone(&acceptor);
            let zone = zone.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                    return;
                };
                let mut len_buf = [0_u8; 2];
                while tls.read_exact(&mut len_buf).await.is_ok() {
                    let mut q = vec![0_u8; usize::from(u16::from_be_bytes(len_buf))];
                    if tls.read_exact(&mut q).await.is_err() {
                        break;
                    }
                    let resp = zone.build_answer(&q);
                    let _ = tls.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = tls.write_all(&resp).await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_doh_dns(zone: DnsZone, cert: &Path, key: &Path) -> (SocketAddr, JoinHandle<()>) {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_alpn_select_callback(|_, client| {
        boring::ssl::select_next_proto(b"\x02h2", client).ok_or(boring::ssl::AlpnError::NOACK)
    });
    builder.set_certificate_chain_file(cert).unwrap();
    builder
        .set_private_key_file(key, boring::ssl::SslFiletype::PEM)
        .unwrap();
    let acceptor = Arc::new(builder.build());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = Arc::clone(&acceptor);
            let zone = zone.clone();
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let zone = zone.clone();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let mut q = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            q.extend_from_slice(&chunk);
                        }
                        let resp = zone.build_answer(&q);
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(Bytes::from(resp), true);
                        }
                    });
                }
            });
        }
    });
    (addr, task)
}

async fn spawn_doq_dns(zone: DnsZone, cert: &Path, key: &Path) -> (SocketAddr, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    cfg.load_cert_chain_from_pem_file(cert.to_str().unwrap())
        .unwrap();
    cfg.load_priv_key_from_pem_file(key.to_str().unwrap())
        .unwrap();
    cfg.set_application_protos(&[b"doq"]).unwrap();
    cfg.set_initial_max_streams_bidi(8);
    cfg.set_initial_max_data(256 * 1024);
    cfg.set_initial_max_stream_data_bidi_local(65_538);
    cfg.set_initial_max_stream_data_bidi_remote(65_538);

    let task = tokio::spawn(async move {
        struct MockDoqConn {
            quic: quiche::Connection,
            reqs: HashMap<u64, Vec<u8>>,
            replied: std::collections::HashSet<u64>,
        }
        let mut conns: HashMap<SocketAddr, MockDoqConn> = HashMap::new();
        let mut next_scid: u64 = 1;
        let mut in_buf = [0_u8; 2048];
        let mut out_buf = [0_u8; 1350];
        let mut stream_buf = [0_u8; 4096];
        loop {
            tokio::select! {
                Ok((len, peer)) = sock.recv_from(&mut in_buf) => {
                        let entry = conns.entry(peer).or_insert_with(|| {
                            let _ = quiche::Header::from_slice(&mut in_buf[..len], 16).unwrap();
                            let mut scid_bytes = [0_u8; 16];
                            scid_bytes[..8].copy_from_slice(&next_scid.to_be_bytes());
                            next_scid += 1;
                            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                            let c = quiche::accept(&scid, None, addr, peer, &mut cfg).unwrap();
                            MockDoqConn {
                                quic: c,
                                reqs: HashMap::new(),
                                replied: std::collections::HashSet::new(),
                            }
                        });
                        let _ = entry.quic.recv(&mut in_buf[..len], quiche::RecvInfo { from: peer, to: addr });
                        if entry.quic.is_established() {
                            let readable: Vec<u64> = entry.quic.readable().collect();
                            for sid in readable {
                                if entry.replied.contains(&sid) {
                                    continue;
                                }
                                let req = entry.reqs.entry(sid).or_default();
                                while let Ok((n, _)) = entry.quic.stream_recv(sid, &mut stream_buf) {
                                    req.extend_from_slice(&stream_buf[..n]);
                                    if req.len() >= 2 {
                                        let qlen = usize::from(u16::from_be_bytes([req[0], req[1]]));
                                        if req.len() >= 2 + qlen {
                                            let resp = zone.build_answer(&req[2..2 + qlen]);
                                            let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
                                            framed.extend_from_slice(&resp);
                                            let _ = entry.quic.stream_send(sid, &framed, true);
                                            entry.replied.insert(sid);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        while let Ok((n, to_info)) = entry.quic.send(&mut out_buf) {
                            let _ = sock.send_to(&out_buf[..n], to_info.to).await;
                        }
                        if entry.quic.is_closed() {
                            conns.remove(&peer);
                        }
                }
                () = tokio::time::sleep(Duration::from_millis(20)) => {
                    conns.retain(|_, entry| {
                        entry.quic.on_timeout();
                        !entry.quic.is_closed()
                    });
                    for entry in conns.values_mut() {
                        while let Ok((n, to_info)) = entry.quic.send(&mut out_buf) {
                            let _ = sock.send_to(&out_buf[..n], to_info.to).await;
                        }
                    }
                }
            }
        }
    });
    (addr, task)
}

async fn spawn_echo_targets() -> (u16, u16, JoinHandle<()>, JoinHandle<()>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let tcp_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });

    (tcp_port, udp_port, tcp_task, udp_task)
}

fn server_config_with_both_transports(
    dir: &Path,
    ca_path: &Path,
    ip_strategy: DnsIpStrategy,
    upstreams: Vec<String>,
) -> ServerConfig {
    let (cert, key, _) = support::write_ec_identity(dir, "proxy", Some("localhost"), true);
    let mut cfg = ServerConfig::default();
    cfg.tls.cert_path = cert;
    cfg.tls.key_path = key;
    cfg.ip_proxy.enabled = false;
    cfg.tcp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    cfg.tcp_proxy.deny_targets = vec!["10.0.0.0/8".into()];
    cfg.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    cfg.udp_proxy.deny_targets = vec!["10.0.0.0/8".into()];
    cfg.dns.mode = DnsMode::Async;
    cfg.dns.ip_strategy = ip_strategy;
    cfg.dns.query_timeout_secs = 3;
    cfg.dns.use_hosts_file = false;
    cfg.dns.ca_cert_path = Some(ca_path.to_path_buf());
    cfg.dns.upstreams = upstreams;

    let mut h3 = ListenerSection {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        transport: ListenerTransport::Http3,
        shards: 1,
        max_datagram_size: None,
        tcp_targets: None,
        udp_targets: None,
        auth: Default::default(),
    };
    h3.auth.enabled = false;
    let mut h2 = h3.clone();
    h2.transport = ListenerTransport::Http2;
    cfg.listeners = vec![h3, h2];
    cfg
}

async fn connect_h2_client(addr: SocketAddr) -> (h2::client::SendRequest<Bytes>, JoinHandle<()>) {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_alpn_protos(b"\x02h2").unwrap();
    let ssl_cfg = builder.build().configure().unwrap();
    let tls = tokio_boring::connect(ssl_cfg, "localhost", tcp)
        .await
        .unwrap();
    let (sender, conn) = h2::client::Builder::new().handshake(tls).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender.ready().await.unwrap(), driver)
}

async fn h2_check_tcp_and_policy(addr: SocketAddr, tcp_port: u16, udp_port: u16) {
    let (mut client, driver) = connect_h2_client(addr).await;

    // 1. Allowed hostname -> TCP echo succeeds.
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("allowed.example.test:{tcp_port}"))
        .body(())
        .unwrap();
    let (resp, mut send) = client.send_request(req, false).unwrap();
    let resp = tokio::time::timeout(TIMEOUT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    send.send_data(Bytes::from_static(b"h2-async-dns"), true)
        .unwrap();
    let mut body = resp.into_body();
    let chunk = tokio::time::timeout(TIMEOUT, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&chunk[..], b"h2-async-dns");

    // 2. Allowed hostname -> CONNECT-UDP capsule echo succeeds.
    let mut udp_req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "https://localhost/.well-known/masque/udp/allowed.example.test/{udp_port}/"
        ))
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    udp_req
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    let (resp, mut udp_send) = client.send_request(udp_req, false).unwrap();
    let resp = tokio::time::timeout(TIMEOUT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut cap = Vec::new();
    let mut capsule_payload = Vec::with_capacity(1 + b"h2-udp-dns".len());
    capsule_payload.push(0);
    capsule_payload.extend_from_slice(b"h2-udp-dns");
    encoder::encode(&CapsuleFrame::Datagram(capsule_payload), &mut cap);
    udp_send.send_data(Bytes::from(cap), false).unwrap();
    let mut udp_body = resp.into_body();
    let mut decoder = CapsuleDecoder::new();
    let frame = tokio::time::timeout(TIMEOUT, async {
        loop {
            let data = udp_body.data().await.unwrap().unwrap();
            let frames = decoder.decode(&data).unwrap();
            if let Some(frame) = frames.into_iter().next() {
                return frame;
            }
        }
    })
    .await
    .unwrap();
    let _ = udp_send.send_data(Bytes::new(), true);
    match frame {
        CapsuleFrame::Datagram(payload) => assert_eq!(&payload[1..], b"h2-udp-dns"),
        other => panic!("unexpected capsule {other:?}"),
    }

    // 3. Policy-denied and mixed DNS answers fail closed with 403.
    for host in ["denied.example.test", "mixed.example.test"] {
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("{host}:{tcp_port}"))
            .body(())
            .unwrap();
        let (resp, _) = client.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(TIMEOUT, resp).await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "host={host}");
    }

    driver.abort();
}

async fn h3_check_tcp_udp_and_policy(addr: SocketAddr, tcp_port: u16, udp_port: u16) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(addr).await.unwrap();
    let local = sock.local_addr().unwrap();

    let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    qcfg.verify_peer(false);
    qcfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();
    qcfg.set_max_idle_timeout(5_000);
    qcfg.set_initial_max_data(1024 * 1024);
    qcfg.set_initial_max_stream_data_bidi_local(256 * 1024);
    qcfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
    qcfg.set_initial_max_stream_data_uni(256 * 1024);
    qcfg.set_initial_max_streams_bidi(32);
    qcfg.set_initial_max_streams_uni(16);
    qcfg.enable_dgram(true, 128, 128);
    qcfg.set_max_recv_udp_payload_size(1350);
    qcfg.set_max_send_udp_payload_size(1350);

    let scid = quiche::ConnectionId::from_ref(&[1_u8; 16]);
    let mut quic = quiche::connect(Some("localhost"), &scid, local, addr, &mut qcfg).unwrap();
    let mut out = [0_u8; 1350];
    let mut inp = [0_u8; 2048];

    while !quic.is_established() {
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let len = tokio::time::timeout(TIMEOUT, sock.recv(&mut inp))
            .await
            .unwrap()
            .unwrap();
        let _ = quic.recv(
            &mut inp[..len],
            quiche::RecvInfo {
                from: addr,
                to: local,
            },
        );
    }

    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut h3 = quiche::h3::Connection::with_transport(&mut quic, &h3_cfg).unwrap();

    let tcp_authority = format!("allowed.example.test:{tcp_port}");
    let tcp_stream = h3
        .send_request(
            &mut quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", tcp_authority.as_bytes()),
            ],
            false,
        )
        .unwrap();

    let udp_path = format!("/.well-known/masque/udp/allowed.example.test/{udp_port}/");
    let udp_stream = h3
        .send_request(
            &mut quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":protocol", b"connect-udp"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"localhost"),
                quiche::h3::Header::new(b":path", udp_path.as_bytes()),
            ],
            false,
        )
        .unwrap();

    let denied_authority = format!("denied.example.test:{tcp_port}");
    let denied_stream = h3
        .send_request(
            &mut quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", denied_authority.as_bytes()),
            ],
            true,
        )
        .unwrap();

    let mut tcp_ok = false;
    let mut udp_ok = false;
    let mut denied_403 = false;
    let mut tcp_echo = Vec::new();
    let mut udp_echo = None;
    let mut dgram_buf = [0_u8; 1350];

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while !(tcp_echo == b"h3-async-dns"
        && udp_echo.as_deref() == Some(b"h3-udp-dns".as_slice())
        && denied_403)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "H3 async DNS assertions timed out (tcp_ok={tcp_ok}, udp_ok={udp_ok}, denied_403={denied_403})"
        );
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let wait = quic
            .timeout()
            .unwrap_or(Duration::from_millis(20))
            .min(Duration::from_millis(20));
        tokio::select! {
            recv = sock.recv(&mut inp) => {
                let len = recv.unwrap();
                let _ = quic.recv(&mut inp[..len], quiche::RecvInfo { from: addr, to: local });
            }
            () = tokio::time::sleep(wait) => {
                quic.on_timeout();
            }
        }

        loop {
            match h3.poll(&mut quic) {
                Ok((id, quiche::h3::Event::Headers { list, .. })) => {
                    let status = list
                        .iter()
                        .find(|h| h.name() == b":status")
                        .map(|h| h.value().to_vec());
                    if id == tcp_stream && status.as_deref() == Some(b"200") {
                        tcp_ok = true;
                        let _ = h3.send_body(&mut quic, tcp_stream, b"h3-async-dns", true);
                    } else if id == udp_stream && status.as_deref() == Some(b"200") {
                        udp_ok = true;
                        let mut pkt = Vec::new();
                        datagram::encode_payload_into(udp_stream, b"h3-udp-dns", &mut pkt).unwrap();
                        let _ = quic.dgram_send(&pkt);
                    } else if id == denied_stream && status.as_deref() == Some(b"403") {
                        denied_403 = true;
                    }
                }
                Ok((id, quiche::h3::Event::Data)) if id == tcp_stream => {
                    let mut buf = [0_u8; 1024];
                    while let Ok(n) = h3.recv_body(&mut quic, id, &mut buf) {
                        tcp_echo.extend_from_slice(&buf[..n]);
                    }
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(error) => panic!("H3 error: {error}"),
            }
        }

        while let Ok(n) = quic.dgram_recv(&mut dgram_buf) {
            if let Ok(decoded) = datagram::decode_ref(&dgram_buf[..n])
                && decoded.stream_id == udp_stream
            {
                udp_echo = Some(decoded.payload.to_vec());
            }
        }
    }
    assert!(tcp_ok && udp_ok && denied_403);
}

#[tokio::test]
async fn live_server_resolves_targets_via_udp_dot_doh_and_doq_upstreams() {
    let dir = support::TempDir::new("masque-async-dns");
    let (ca_path, dns_cert, dns_key) = generate_dns_ca_and_leaf(dir.path());
    let (tcp_port, udp_port, tcp_echo, udp_echo) = spawn_echo_targets().await;

    let mut records = HashMap::new();
    records.insert(
        "allowed.example.test".to_string(),
        (vec![Ipv4Addr::LOCALHOST], vec![]),
    );
    records.insert(
        "denied.example.test".to_string(),
        (vec![Ipv4Addr::new(10, 0, 0, 5)], vec![]),
    );
    records.insert(
        "mixed.example.test".to_string(),
        (
            vec![Ipv4Addr::LOCALHOST, Ipv4Addr::new(10, 0, 0, 5)],
            vec![],
        ),
    );
    records.insert(
        "dualstack.example.test".to_string(),
        (vec![Ipv4Addr::LOCALHOST], vec![Ipv6Addr::LOCALHOST]),
    );
    let zone = DnsZone(Arc::new(records));

    let (udp_dns_addr, udp_dns_task) = spawn_udp_dns(zone.clone()).await;
    let (dot_dns_addr, dot_dns_task) = spawn_dot_dns(zone.clone(), &dns_cert, &dns_key).await;
    let (doh_dns_addr, doh_dns_task) = spawn_doh_dns(zone.clone(), &dns_cert, &dns_key).await;
    let (doq_dns_addr, doq_dns_task) = spawn_doq_dns(zone, &dns_cert, &dns_key).await;

    // Exercise DoH + DoQ on HTTP/3 and HTTP/2, as well as UDP + DoT.
    for (upstream, strategy) in [
        (
            format!("https://{doh_dns_addr}/dns-query#resolver.example.test"),
            DnsIpStrategy::Ipv4Only,
        ),
        (
            format!("quic://{doq_dns_addr}#resolver.example.test"),
            DnsIpStrategy::Ipv4First,
        ),
        (
            format!("tls://{dot_dns_addr}#resolver.example.test"),
            DnsIpStrategy::Ipv6First,
        ),
        (format!("udp://{udp_dns_addr}"), DnsIpStrategy::Ipv4Only),
    ] {
        let cfg =
            server_config_with_both_transports(dir.path(), &ca_path, strategy, vec![upstream]);
        let mut server = Server::bind(cfg).await.unwrap();
        let addrs = server.listen_addrs().to_vec();
        let h3_addr = addrs[0];
        let h2_addr = addrs[1];
        let srv_task = tokio::spawn(async move {
            server.run().await.unwrap();
        });

        h2_check_tcp_and_policy(h2_addr, tcp_port, udp_port).await;
        h3_check_tcp_udp_and_policy(h3_addr, tcp_port, udp_port).await;

        srv_task.abort();
    }

    // Verify ipv6_only rejects an IPv4-only record with 502 while ipv4_only succeeds.
    let v6_only_cfg = server_config_with_both_transports(
        dir.path(),
        &ca_path,
        DnsIpStrategy::Ipv6Only,
        vec![format!("udp://{udp_dns_addr}")],
    );
    let mut server = Server::bind(v6_only_cfg).await.unwrap();
    let h2_addr = server.listen_addrs()[1];
    let srv_task = tokio::spawn(async move {
        server.run().await.unwrap();
    });
    let (mut client, driver) = connect_h2_client(h2_addr).await;
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("allowed.example.test:{tcp_port}"))
        .body(())
        .unwrap();
    let (resp, _) = client.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(TIMEOUT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    driver.abort();
    srv_task.abort();
    tcp_echo.abort();
    udp_echo.abort();
    udp_dns_task.abort();
    dot_dns_task.abort();
    doh_dns_task.abort();
    doq_dns_task.abort();
}

#[tokio::test]
async fn live_server_maps_dns_query_timeout_to_504_dns_timeout() {
    let dir = support::TempDir::new("masque-async-dns-timeout");
    let ca_path = dir.path().join("unused-ca.crt");
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = server_config_with_both_transports(
        dir.path(),
        &ca_path,
        DnsIpStrategy::Ipv4Only,
        vec![format!("udp://{}", silent.local_addr().unwrap())],
    );
    cfg.dns.query_timeout_secs = 1;
    cfg.dns.ca_cert_path = None;
    cfg.tcp_proxy.connect_timeout_secs = 10;
    cfg.tcp_proxy.include_proxy_status = true;
    cfg.udp_proxy.connect_timeout_secs = 10;
    cfg.udp_proxy.include_proxy_status = true;
    let credentials = format!("Basic {}", STANDARD.encode("alice:secret"));
    let password_hash = masque::auth::hash_password(b"secret").unwrap();
    for listener in &mut cfg.listeners {
        listener.auth.enabled = true;
        listener.auth.mode = AuthMode::Basic;
        listener.auth.users = vec![BasicUser {
            username: "alice".into(),
            password_hash: password_hash.clone(),
            ..BasicUser::default()
        }];
    }

    let mut server = Server::bind(cfg).await.unwrap();
    let addrs = server.listen_addrs().to_vec();
    let h3_addr = addrs[0];
    let h2_addr = addrs[1];
    let srv_task = tokio::spawn(async move {
        server.run().await.unwrap();
    });

    // HTTP/2 CONNECT hitting resolver's 1s query timeout before the 10s connect deadline.
    let (mut h2_client, driver) = connect_h2_client(h2_addr).await;
    let h2_req = Request::builder()
        .method(Method::CONNECT)
        .uri("timedout.example.test:443")
        .header("proxy-authorization", credentials.as_str())
        .body(())
        .unwrap();
    let (h2_resp, _) = h2_client.send_request(h2_req, true).unwrap();
    let h2_resp = tokio::time::timeout(TIMEOUT, h2_resp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(h2_resp.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        h2_resp
            .headers()
            .get("proxy-status")
            .and_then(|v| v.to_str().ok()),
        Some("masque; error=dns_timeout")
    );
    driver.abort();

    // HTTP/3 CONNECT hitting resolver's 1s query timeout before the 10s connect deadline.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(h3_addr).await.unwrap();
    let local = sock.local_addr().unwrap();
    let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    qcfg.verify_peer(false);
    qcfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();
    qcfg.set_max_idle_timeout(5_000);
    qcfg.set_initial_max_data(1024 * 1024);
    qcfg.set_initial_max_stream_data_bidi_local(256 * 1024);
    qcfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
    qcfg.set_initial_max_stream_data_uni(256 * 1024);
    qcfg.set_initial_max_streams_bidi(8);
    qcfg.set_initial_max_streams_uni(8);
    let scid = quiche::ConnectionId::from_ref(&[2_u8; 16]);
    let mut quic = quiche::connect(Some("localhost"), &scid, local, h3_addr, &mut qcfg).unwrap();
    let mut out = [0_u8; 1350];
    let mut inp = [0_u8; 2048];
    while !quic.is_established() {
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let len = tokio::time::timeout(TIMEOUT, sock.recv(&mut inp))
            .await
            .unwrap()
            .unwrap();
        let _ = quic.recv(
            &mut inp[..len],
            quiche::RecvInfo {
                from: h3_addr,
                to: local,
            },
        );
    }
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut h3 = quiche::h3::Connection::with_transport(&mut quic, &h3_cfg).unwrap();
    let stream_id = h3
        .send_request(
            &mut quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", b"timedout.example.test:443"),
                quiche::h3::Header::new(b"proxy-authorization", credentials.as_bytes()),
            ],
            false,
        )
        .unwrap();

    let mut observed: Option<(Vec<u8>, Option<Vec<u8>>)> = None;
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while observed.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "H3 timeout test timed out"
        );
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let wait = quic
            .timeout()
            .unwrap_or(Duration::from_millis(20))
            .min(Duration::from_millis(20));
        tokio::select! {
            recv = sock.recv(&mut inp) => {
                let len = recv.unwrap();
                let _ = quic.recv(&mut inp[..len], quiche::RecvInfo { from: h3_addr, to: local });
            }
            () = tokio::time::sleep(wait) => {
                quic.on_timeout();
            }
        }
        loop {
            match h3.poll(&mut quic) {
                Ok((id, quiche::h3::Event::Headers { list, .. })) if id == stream_id => {
                    let status = list
                        .iter()
                        .find(|h| h.name() == b":status")
                        .map(|h| h.value().to_vec())
                        .unwrap();
                    let proxy_status = list
                        .iter()
                        .find(|h| h.name() == b"proxy-status")
                        .map(|h| h.value().to_vec());
                    observed = Some((status, proxy_status));
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(error) => panic!("H3 error: {error}"),
            }
        }
    }
    let (status, proxy_status) = observed.unwrap();
    assert_eq!(status, b"504");
    assert_eq!(
        proxy_status.as_deref(),
        Some(b"masque; error=dns_timeout".as_slice())
    );

    srv_task.abort();
}

#[tokio::test]
async fn shared_dns_cache_reuses_entries_across_transports_and_enforces_per_caller_policy() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = support::TempDir::new("masque-async-dns-shared-cache");
    let ca_path = dir.path().join("unused-ca.crt");

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let tcp_echo = tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    let udp_echo = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        while let Ok((len, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..len], peer).await;
        }
    });

    let mut map = ZoneMap::new();
    map.insert(
        "shared.example.test".into(),
        (vec![Ipv4Addr::LOCALHOST], vec![]),
    );
    let zone = DnsZone(Arc::new(map));
    let query_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&query_count);
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        while let Ok((len, peer)) = dns_sock.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let resp = zone.build_answer(&buf[..len]);
            let _ = dns_sock.send_to(&resp, peer).await;
        }
    });

    let mut cfg = server_config_with_both_transports(
        dir.path(),
        &ca_path,
        DnsIpStrategy::Ipv4Only,
        vec![format!("udp://{dns_addr}")],
    );
    cfg.dns.ca_cert_path = None;
    cfg.dns.cache_max_entries = 64;
    cfg.dns.cache_max_ttl_secs = 60;
    // Allow TCP on port tcp_port globally, restrict UDP on the HTTP/3 listener to deny udp_port
    // indirectly by allowing only tcp_port on HTTP/2 listener 1 via tcp_targets:
    cfg.listeners[1].tcp_targets = Some(masque::config::TargetRestrictionSection {
        allow_targets: None,
        deny_targets: vec![],
        allow_ports: Some(vec![tcp_port]),
    });

    let mut server = Server::bind(cfg).await.unwrap();
    let addrs = server.listen_addrs().to_vec();
    let h3_addr = addrs[0];
    let h2_addr = addrs[1];
    let srv_task = tokio::spawn(async move {
        server.run().await.unwrap();
    });

    // 1. HTTP/2 CONNECT populates the shared cache (exactly 1 DNS query for ipv4_only).
    let (mut h2_client, driver) = connect_h2_client(h2_addr).await;
    let req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("shared.example.test:{tcp_port}"))
        .body(())
        .unwrap();
    let (resp, mut send) = h2_client.send_request(req, false).unwrap();
    let resp = tokio::time::timeout(TIMEOUT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    send.send_data(Bytes::from_static(b"cached"), true).unwrap();
    let mut body = resp.into_body();
    let chunk = tokio::time::timeout(TIMEOUT, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&chunk[..], b"cached");
    assert_eq!(query_count.load(Ordering::SeqCst), 1);

    // 2. HTTP/2 listener port restriction still rejects a cached host on a disallowed port.
    let denied_req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("shared.example.test:{}", tcp_port.wrapping_add(1)))
        .body(())
        .unwrap();
    let (denied_resp, _) = h2_client.send_request(denied_req, true).unwrap();
    let denied_resp = tokio::time::timeout(TIMEOUT, denied_resp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(denied_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(query_count.load(Ordering::SeqCst), 1);
    driver.abort();

    // 3. HTTP/3 CONNECT-UDP hits the exact same shared cache with zero additional DNS queries.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(h3_addr).await.unwrap();
    let local = sock.local_addr().unwrap();
    let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    qcfg.verify_peer(false);
    qcfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .unwrap();
    qcfg.set_max_idle_timeout(5_000);
    qcfg.set_initial_max_data(1024 * 1024);
    qcfg.set_initial_max_stream_data_bidi_local(256 * 1024);
    qcfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
    qcfg.set_initial_max_stream_data_uni(256 * 1024);
    qcfg.set_initial_max_streams_bidi(8);
    qcfg.set_initial_max_streams_uni(8);
    qcfg.enable_dgram(true, 64, 64);
    let scid = quiche::ConnectionId::from_ref(&[9_u8; 16]);
    let mut quic = quiche::connect(Some("localhost"), &scid, local, h3_addr, &mut qcfg).unwrap();
    let mut out = [0_u8; 1350];
    let mut inp = [0_u8; 2048];
    while !quic.is_established() {
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let len = tokio::time::timeout(TIMEOUT, sock.recv(&mut inp))
            .await
            .unwrap()
            .unwrap();
        let _ = quic.recv(
            &mut inp[..len],
            quiche::RecvInfo {
                from: h3_addr,
                to: local,
            },
        );
    }
    let mut h3_cfg = quiche::h3::Config::new().unwrap();
    h3_cfg.enable_extended_connect(true);
    let mut h3 = quiche::h3::Connection::with_transport(&mut quic, &h3_cfg).unwrap();
    let udp_path = format!("/.well-known/masque/udp/shared.example.test/{udp_port}/");
    let udp_stream = h3
        .send_request(
            &mut quic,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":protocol", b"connect-udp"),
                quiche::h3::Header::new(b":scheme", b"https"),
                quiche::h3::Header::new(b":authority", b"localhost"),
                quiche::h3::Header::new(b":path", udp_path.as_bytes()),
            ],
            false,
        )
        .unwrap();
    let mut status = None;
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while status.is_none() {
        assert!(tokio::time::Instant::now() < deadline);
        while let Ok((len, _)) = quic.send(&mut out) {
            sock.send(&out[..len]).await.unwrap();
        }
        let wait = quic
            .timeout()
            .unwrap_or(Duration::from_millis(20))
            .min(Duration::from_millis(20));
        tokio::select! {
            recv = sock.recv(&mut inp) => {
                let len = recv.unwrap();
                let _ = quic.recv(&mut inp[..len], quiche::RecvInfo { from: h3_addr, to: local });
            }
            () = tokio::time::sleep(wait) => { quic.on_timeout(); }
        }
        while let Ok((id, event)) = h3.poll(&mut quic) {
            if id == udp_stream
                && let quiche::h3::Event::Headers { list, .. } = event
            {
                status = list
                    .iter()
                    .find(|h| h.name() == b":status")
                    .map(|h| h.value().to_vec());
            }
        }
    }
    assert_eq!(status.as_deref(), Some(b"200".as_slice()));
    assert_eq!(
        query_count.load(Ordering::SeqCst),
        1,
        "HTTP/3 must reuse the HTTP/2-populated shared DNS cache"
    );

    srv_task.abort();
    tcp_echo.abort();
    udp_echo.abort();
    dns_task.abort();
}
