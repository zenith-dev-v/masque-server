//! Cancel-safe async DNS transports: UDP (with TCP fallback), TCP, DoT, DoH, and DoQ.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use boring::ssl::{ConnectConfiguration, SslConnector, SslMethod};
use boring::x509::X509;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc, oneshot};

use super::cache_core::{HttpAge, apply_http_age_to_ttl, merge_http_age_header};
use crate::config::{DnsProtocol, DnsUpstream};
use crate::dns::{
    DnsResponse, DnsWireError, MAX_DNS_TCP_MESSAGE, MAX_DNS_UDP_PACKET, RecordType,
    decode_response, encode_query,
};
use crate::fxhash::FxHashMap;

const MAX_DOT_IDLE_CONNECTIONS: usize = 8;
const DOT_IDLE_TTL: Duration = Duration::from_secs(30);
const MAX_HTTP1_HEADER_BYTES: usize = 8 * 1024;
const DOQ_QUIC_BUFFER_SIZE: usize = 1350;
const DOQ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DOQ_IN_FLIGHT: usize = 64;

/// Transport failure distinguishing incomplete DNS snapshots from ordinary I/O errors.
#[derive(Debug)]
pub(crate) enum ExchangeError {
    SnapshotIncomplete(io::Error),
    Io(io::Error),
}

impl ExchangeError {
    pub(crate) fn is_invalid_data(&self) -> bool {
        match self {
            Self::SnapshotIncomplete(_) => true,
            Self::Io(error) => error.kind() == ErrorKind::InvalidData,
        }
    }
}

impl From<io::Error> for ExchangeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Configured upstream resolver transport ready for concurrent async queries.
pub(crate) enum UpstreamTransport {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot(DotUpstream),
    Doh(DohUpstream),
    Doq(Box<DoqUpstream>),
}

impl UpstreamTransport {
    pub(crate) fn from_config(
        upstream: &DnsUpstream,
        tls: Option<&TlsClientContexts>,
        ca_cert_path: Option<&str>,
        query_timeout: Duration,
    ) -> anyhow::Result<Self> {
        match upstream.protocol {
            DnsProtocol::Udp => Ok(Self::Udp(upstream.address)),
            DnsProtocol::Tcp => Ok(Self::Tcp(upstream.address)),
            DnsProtocol::Dot => {
                let tls = tls.context("missing TLS client context for DoT upstream")?;
                let server_name = upstream
                    .server_name
                    .clone()
                    .unwrap_or_else(|| upstream.address.ip().to_string());
                Ok(Self::Dot(DotUpstream {
                    address: upstream.address,
                    server_name,
                    connector: tls.dot.clone(),
                    pool: Mutex::new(VecDeque::with_capacity(MAX_DOT_IDLE_CONNECTIONS)),
                }))
            }
            DnsProtocol::Doh => {
                let tls = tls.context("missing TLS client context for DoH upstream")?;
                let server_name = upstream
                    .server_name
                    .clone()
                    .unwrap_or_else(|| upstream.address.ip().to_string());
                let authority = format_http_authority(&server_name, upstream.address.port());
                let path = upstream
                    .path
                    .clone()
                    .unwrap_or_else(|| "/dns-query".to_string());
                Ok(Self::Doh(DohUpstream {
                    address: upstream.address,
                    server_name,
                    authority,
                    path,
                    connector: tls.doh.clone(),
                    h2_slot: Mutex::new(None),
                    next_gen: AtomicU64::new(1),
                }))
            }
            DnsProtocol::Doq => {
                let server_name = upstream
                    .server_name
                    .clone()
                    .unwrap_or_else(|| upstream.address.ip().to_string());
                let idle_timeout = DOQ_IDLE_TIMEOUT.max(query_timeout);
                let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)
                    .map_err(|error| anyhow::anyhow!("DoQ config failed: {error}"))?;
                config.verify_peer(true);
                if let Some(ca_path) = ca_cert_path {
                    config
                        .load_verify_locations_from_file(ca_path)
                        .with_context(|| format!("DoQ CA load failed for {ca_path}"))?;
                }
                config
                    .set_application_protos(&[b"doq"])
                    .map_err(|error| anyhow::anyhow!("DoQ ALPN failed: {error}"))?;
                config.set_initial_max_streams_bidi(MAX_DOQ_IN_FLIGHT as u64);
                config.set_initial_max_data(1024 * 1024);
                config.set_initial_max_stream_data_bidi_local(65_538);
                config.set_initial_max_stream_data_bidi_remote(65_538);
                config.set_max_idle_timeout(idle_timeout.as_millis() as u64);
                Ok(Self::Doq(Box::new(DoqUpstream {
                    address: upstream.address,
                    server_name,
                    config: StdMutex::new(config),
                    conn_slot: Mutex::new(None),
                    next_gen: AtomicU64::new(1),
                })))
            }
        }
    }

    pub(crate) async fn exchange(
        &self,
        host: &str,
        qtype: RecordType,
    ) -> Result<DnsResponse, ExchangeError> {
        match self {
            Self::Udp(addr) => exchange_udp(*addr, host, qtype).await,
            Self::Tcp(addr) => exchange_tcp(*addr, host, qtype).await,
            Self::Dot(dot) => Box::pin(dot.exchange(host, qtype)).await,
            Self::Doh(doh) => Box::pin(doh.exchange(host, qtype)).await,
            Self::Doq(doq) => Box::pin(doq.exchange(host, qtype)).await,
        }
    }

    pub(crate) fn tcp_fallback_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Udp(addr) => Some(*addr),
            Self::Tcp(_) | Self::Dot(_) | Self::Doh(_) | Self::Doq(_) => None,
        }
    }
}

/// Shared TLS connector templates for encrypted DNS upstreams.
pub(crate) struct TlsClientContexts {
    dot: SslConnector,
    doh: SslConnector,
}

impl TlsClientContexts {
    pub(crate) fn new(ca_cert_path: Option<&Path>) -> anyhow::Result<Self> {
        let dot = build_connector(b"\x03dot", ca_cert_path)?;
        let doh = build_connector(b"\x02h2\x08http/1.1", ca_cert_path)?;
        Ok(Self { dot, doh })
    }
}

fn build_connector(alpn: &[u8], ca_cert_path: Option<&Path>) -> anyhow::Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())
        .context("failed to initialize BoringSSL DNS client connector")?;
    builder
        .set_alpn_protos(alpn)
        .context("failed to set ALPN protocols on DNS client connector")?;
    if let Some(ca_path) = ca_cert_path {
        builder.set_ca_file(ca_path).with_context(|| {
            format!(
                "failed to load dns.ca_cert_path {} into BoringSSL",
                ca_path.display()
            )
        })?;
    }
    Ok(builder.build())
}

fn configure_tls(connector: &SslConnector, server_name: &str) -> io::Result<ConnectConfiguration> {
    let mut cfg = connector
        .configure()
        .map_err(|error| io::Error::other(format!("DNS TLS configure failed: {error}")))?;
    // Never transmit an IP address as a TLS SNI extension; keep certificate IP
    // SAN verification enabled.
    if server_name.parse::<IpAddr>().is_ok() {
        cfg.set_use_server_name_indication(false);
    }
    Ok(cfg)
}

fn random_query_id() -> io::Result<u16> {
    let mut bytes = [0_u8; 2];
    crate::crypto::rand_bytes(&mut bytes)
        .map_err(|_| io::Error::other("system RNG failed for DNS transaction ID"))?;
    Ok(u16::from_be_bytes(bytes))
}

fn encode_dns_query(id: u16, host: &str, qtype: RecordType) -> io::Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(64);
    encode_query(id, host, qtype, &mut packet)
        .map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?;
    Ok(packet)
}

fn decode_dns_response(
    packet: &[u8],
    expected_id: u16,
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError> {
    decode_response(packet, expected_id, host, qtype).map_err(|error| match error {
        DnsWireError::TooManyRecords => {
            ExchangeError::SnapshotIncomplete(io::Error::new(ErrorKind::InvalidData, error))
        }
        other => ExchangeError::Io(io::Error::new(ErrorKind::InvalidData, other)),
    })
}

fn decode_doh_response(
    packet: &[u8],
    host: &str,
    qtype: RecordType,
    http_age: HttpAge,
) -> Result<DnsResponse, ExchangeError> {
    let mut response = decode_dns_response(packet, 0, host, qtype)?;
    response.min_ttl = apply_http_age_to_ttl(response.min_ttl, http_age);
    Ok(response)
}

fn bind_addr_for(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    }
}

async fn exchange_udp(
    addr: SocketAddr,
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError> {
    let socket = UdpSocket::bind(bind_addr_for(addr)).await?;
    socket.connect(addr).await?;

    let id = random_query_id()?;
    let query = encode_dns_query(id, host, qtype)?;
    socket.send(&query).await?;

    let mut buf = vec![0_u8; MAX_DNS_UDP_PACKET];
    let len = socket.recv(&mut buf).await?;
    decode_dns_response(&buf[..len], id, host, qtype)
}

pub(crate) async fn exchange_tcp(
    addr: SocketAddr,
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError> {
    let mut stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let id = random_query_id()?;
    exchange_framed_stream(&mut stream, id, host, qtype).await
}

async fn exchange_framed_stream<S>(
    stream: &mut S,
    query_id: u16,
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let query = encode_dns_query(query_id, host, qtype)?;
    let query_len = u16::try_from(query.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "DNS query exceeds 65535 bytes"))?;

    stream.write_all(&query_len.to_be_bytes()).await?;
    stream.write_all(&query).await?;
    stream.flush().await?;

    let mut len_buf = [0_u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    if resp_len < 12 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "DNS TCP/DoT response shorter than 12-byte header",
        )
        .into());
    }

    let mut resp_buf = vec![0_u8; resp_len];
    stream.read_exact(&mut resp_buf).await?;
    decode_dns_response(&resp_buf, query_id, host, qtype)
}

/// DNS over TLS (RFC 7858) upstream with a bounded idle connection pool.
pub(crate) struct DotUpstream {
    address: SocketAddr,
    server_name: String,
    connector: SslConnector,
    pool: Mutex<VecDeque<(tokio_boring::SslStream<TcpStream>, Instant)>>,
}

impl DotUpstream {
    async fn take_pooled_stream(&self) -> Option<tokio_boring::SslStream<TcpStream>> {
        let mut pool = self.pool.lock().await;
        let now = Instant::now();
        while let Some((stream, last_used)) = pool.pop_front() {
            if now.duration_since(last_used) <= DOT_IDLE_TTL {
                return Some(stream);
            }
        }
        None
    }

    async fn return_pooled_stream(&self, stream: tokio_boring::SslStream<TcpStream>) {
        let mut pool = self.pool.lock().await;
        let now = Instant::now();
        while let Some((_, last_used)) = pool.front() {
            if now.duration_since(*last_used) > DOT_IDLE_TTL {
                pool.pop_front();
            } else {
                break;
            }
        }
        if pool.len() < MAX_DOT_IDLE_CONNECTIONS {
            pool.push_back((stream, now));
        }
    }

    async fn exchange(&self, host: &str, qtype: RecordType) -> Result<DnsResponse, ExchangeError> {
        if let Some(mut pooled) = self.take_pooled_stream().await {
            let id = random_query_id()?;
            match exchange_framed_stream(&mut pooled, id, host, qtype).await {
                Ok(response) => {
                    self.return_pooled_stream(pooled).await;
                    return Ok(response);
                }
                Err(error @ ExchangeError::SnapshotIncomplete(_)) => return Err(error),
                Err(ExchangeError::Io(_)) => {}
            }
        }

        let tcp = TcpStream::connect(self.address).await?;
        let _ = tcp.set_nodelay(true);
        let cfg = configure_tls(&self.connector, &self.server_name)?;
        let mut tls = tokio_boring::connect(cfg, &self.server_name, tcp)
            .await
            .map_err(|error| io::Error::other(format!("DoT TLS handshake failed: {error}")))?;
        let id = random_query_id()?;
        let response = exchange_framed_stream(&mut tls, id, host, qtype).await?;
        self.return_pooled_stream(tls).await;
        Ok(response)
    }
}

/// DNS over HTTPS (RFC 8484) upstream supporting HTTP/2 multiplexing and HTTP/1.1 fallback.
pub(crate) struct DohUpstream {
    address: SocketAddr,
    server_name: String,
    authority: String,
    path: String,
    connector: SslConnector,
    h2_slot: Mutex<Option<(u64, h2::client::SendRequest<Bytes>)>>,
    next_gen: AtomicU64,
}

impl DohUpstream {
    async fn exchange(&self, host: &str, qtype: RecordType) -> Result<DnsResponse, ExchangeError> {
        // RFC 8484 §4.1 requires DNS Message ID 0 for DoH queries.
        let query = encode_dns_query(0, host, qtype)?;

        let cached_sender = self.h2_slot.lock().await.clone();

        if let Some((used_gen, sender)) = cached_sender {
            match send_h2_doh_query(sender, &self.authority, &self.path, &query, host, qtype).await
            {
                Ok(response) => return Ok(response),
                Err(error) if error.is_invalid_data() => return Err(error),
                Err(_) => {
                    let mut slot = self.h2_slot.lock().await;
                    if slot
                        .as_ref()
                        .is_some_and(|(generation, _)| *generation == used_gen)
                    {
                        *slot = None;
                    }
                }
            }
        }

        let tcp = TcpStream::connect(self.address).await?;
        let _ = tcp.set_nodelay(true);
        let cfg = configure_tls(&self.connector, &self.server_name)?;
        let tls = tokio_boring::connect(cfg, &self.server_name, tcp)
            .await
            .map_err(|error| io::Error::other(format!("DoH TLS handshake failed: {error}")))?;

        if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
            let mut builder = h2::client::Builder::new();
            builder
                .initial_window_size(256 * 1024)
                .initial_connection_window_size(1024 * 1024);
            let (sender, connection) = builder
                .handshake(tls)
                .await
                .map_err(|error| io::Error::other(format!("DoH H2 handshake failed: {error}")))?;
            // Let the connection driver exit naturally once all clones and
            // in-flight streams finish so concurrent cold lookups never abort
            // each other.
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
            *self.h2_slot.lock().await = Some((generation, sender.clone()));
            send_h2_doh_query(sender, &self.authority, &self.path, &query, host, qtype).await
        } else {
            send_h1_doh_query(tls, &self.authority, &self.path, &query, host, qtype).await
        }
    }
}

async fn send_h2_doh_query(
    sender: h2::client::SendRequest<Bytes>,
    authority: &str,
    path: &str,
    query: &[u8],
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError> {
    let mut ready = sender
        .ready()
        .await
        .map_err(|error| io::Error::new(ErrorKind::BrokenPipe, format!("DoH H2 ready: {error}")))?;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .header(http::header::CONTENT_LENGTH, query.len())
        .body(())
        .map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?;

    let (response_future, mut body_send) = ready
        .send_request(request, false)
        .map_err(|error| io::Error::new(ErrorKind::BrokenPipe, format!("DoH H2 send: {error}")))?;
    body_send
        .send_data(Bytes::copy_from_slice(query), true)
        .map_err(|error| io::Error::new(ErrorKind::BrokenPipe, format!("DoH H2 body: {error}")))?;

    let response = response_future
        .await
        .map_err(|error| io::Error::new(ErrorKind::ConnectionReset, format!("DoH H2: {error}")))?;
    if response.status() != http::StatusCode::OK {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("DoH server returned HTTP {}", response.status()),
        )
        .into());
    }

    let mut http_age: Option<HttpAge> = None;
    for value in response.headers().get_all(http::header::AGE) {
        http_age = merge_http_age_header(http_age, value.to_str().ok());
    }
    let http_age = http_age.unwrap_or(HttpAge::Seconds(0));

    let mut body = response.into_body();
    let mut payload = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|error| io::Error::other(format!("DoH H2 read: {error}")))?;
        if payload.len() + chunk.len() > MAX_DNS_TCP_MESSAGE {
            return Err(
                io::Error::new(ErrorKind::InvalidData, "DoH response exceeds 65535 bytes").into(),
            );
        }
        payload.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    decode_doh_response(&payload, host, qtype, http_age)
}

async fn send_h1_doh_query<S>(
    mut stream: S,
    authority: &str,
    path: &str,
    query: &[u8],
    host: &str,
    qtype: RecordType,
) -> Result<DnsResponse, ExchangeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let max_total = MAX_HTTP1_HEADER_BYTES + MAX_DNS_TCP_MESSAGE + 1024;
    let mut raw = Vec::new();
    let mut header_end = None;
    let mut chunk = vec![0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        if raw.len() + read > max_total {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH HTTP/1.1 response exceeds size limit",
            )
            .into());
        }
        raw.extend_from_slice(&chunk[..read]);
        if header_end.is_none() {
            if let Some(pos) = find_header_end(&raw) {
                header_end = Some(pos);
            } else if raw.len() > MAX_HTTP1_HEADER_BYTES {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "DoH HTTP/1.1 response headers exceed 8 KiB",
                )
                .into());
            }
        }
    }

    let header_end = header_end.ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            "incomplete DoH HTTP/1.1 response headers",
        )
    })?;
    let meta = parse_http1_response_headers(&raw[..header_end])?;

    let raw_body = &raw[header_end + 4..];
    let body = if meta.chunked {
        decode_http1_chunked(raw_body)?
    } else if let Some(len) = meta.content_length {
        if len > MAX_DNS_TCP_MESSAGE || raw_body.len() < len {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid or truncated DoH HTTP/1.1 Content-Length body",
            )
            .into());
        }
        raw_body[..len].to_vec()
    } else {
        if raw_body.len() > MAX_DNS_TCP_MESSAGE {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH HTTP/1.1 response body exceeds 65535 bytes",
            )
            .into());
        }
        raw_body.to_vec()
    };

    decode_doh_response(&body, host, qtype, meta.http_age)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Http1ResponseMeta {
    content_length: Option<usize>,
    chunked: bool,
    http_age: HttpAge,
}

#[inline]
fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
fn is_http_field_value_byte(b: u8) -> bool {
    b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80
}

#[inline]
fn trim_http_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn parse_http1_status_line(line: &[u8]) -> io::Result<u16> {
    if line.len() < 12 || !line.starts_with(b"HTTP/1.") || !line[7].is_ascii_digit() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid HTTP/1.1 status line",
        ));
    }
    if line[8] != b' ' || !line[9..12].iter().all(u8::is_ascii_digit) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid HTTP/1.1 status line",
        ));
    }
    if line.len() > 12
        && (line[12] != b' ' || !line[13..].iter().copied().all(is_http_field_value_byte))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid HTTP/1.1 status line",
        ));
    }
    let code = u16::from(line[9] - b'0') * 100
        + u16::from(line[10] - b'0') * 10
        + u16::from(line[11] - b'0');
    Ok(code)
}

fn parse_http1_content_length(value: &[u8]) -> io::Result<usize> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DoH HTTP/1.1 Content-Length header",
        ));
    }
    let mut len: usize = 0;
    for &byte in value {
        len = len
            .checked_mul(10)
            .and_then(|v| v.checked_add(usize::from(byte - b'0')))
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "overflowing DoH HTTP/1.1 Content-Length header",
                )
            })?;
    }
    Ok(len)
}

/// Parse HTTP/1.1 response headers by raw bytes per RFC 9110 §5.5 so `obs-text`
/// octets in unrelated or `Age` headers never discard a valid DNS response.
///
/// Non-UTF-8 `Age` values map to `HttpAge::Invalid` (matching HTTP/2), causing
/// the caller to skip caching while preserving the current answer.
fn parse_http1_response_headers(header_bytes: &[u8]) -> io::Result<Http1ResponseMeta> {
    let mut rest = header_bytes;
    let status_end = rest
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(rest.len());
    let status_line = &rest[..status_end];
    let status_code = parse_http1_status_line(status_line)?;
    if status_code != 200 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("DoH server returned HTTP {status_code}"),
        ));
    }
    rest = if status_end < rest.len() {
        &rest[status_end + 2..]
    } else {
        b""
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut http_age: Option<HttpAge> = None;

    while !rest.is_empty() {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(rest.len());
        let line = &rest[..line_end];
        rest = if line_end < rest.len() {
            &rest[line_end + 2..]
        } else {
            b""
        };

        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "malformed DoH HTTP/1.1 header line",
            ));
        };
        let name = &line[..colon];
        let raw_value = &line[colon + 1..];
        if name.is_empty() || !name.iter().copied().all(is_http_token_byte) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid DoH HTTP/1.1 header name",
            ));
        }
        if !raw_value.iter().copied().all(is_http_field_value_byte) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid byte in DoH HTTP/1.1 header value",
            ));
        }
        let value = trim_http_ows(raw_value);
        if name.eq_ignore_ascii_case(b"content-length") {
            let parsed = parse_http1_content_length(value)?;
            if content_length.is_some_and(|existing| existing != parsed) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "conflicting DoH HTTP/1.1 Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if value
                .split(|&b| b == b',')
                .any(|token| trim_http_ows(token).eq_ignore_ascii_case(b"chunked"))
            {
                chunked = true;
            }
        } else if name.eq_ignore_ascii_case(b"age") {
            http_age = merge_http_age_header(http_age, std::str::from_utf8(value).ok());
        }
    }

    Ok(Http1ResponseMeta {
        content_length,
        chunked,
        http_age: http_age.unwrap_or(HttpAge::Seconds(0)),
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn decode_http1_chunked(mut input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "truncated HTTP/1.1 chunk size",
            ));
        };
        let line = std::str::from_utf8(&input[..pos])
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid chunk size"))?;
        let hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid hex chunk size"))?;
        input = &input[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if out.len() + size > MAX_DNS_TCP_MESSAGE || input.len() < size + 2 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "oversized or truncated HTTP/1.1 chunk",
            ));
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "missing CRLF after HTTP/1.1 chunk",
            ));
        }
        input = &input[size + 2..];
    }
}

fn format_http_authority(host: &str, port: u16) -> String {
    let bracketed = if let Ok(ip) = host.parse::<IpAddr>()
        && ip.is_ipv6()
    {
        format!("[{ip}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

struct DoqPendingQuery {
    framed_query: Vec<u8>,
    reply: oneshot::Sender<Result<Vec<u8>, ExchangeError>>,
}

struct DoqStreamState {
    framed_query: Vec<u8>,
    written: usize,
    resp_buf: Vec<u8>,
    reply: oneshot::Sender<Result<Vec<u8>, ExchangeError>>,
}

#[derive(Clone)]
struct DoqConnHandle {
    tx: mpsc::Sender<DoqPendingQuery>,
}

impl DoqConnHandle {
    async fn send(&self, framed_query: Vec<u8>) -> Result<Vec<u8>, ExchangeError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(DoqPendingQuery {
                framed_query,
                reply: reply_tx,
            })
            .await
            .map_err(|_| io::Error::new(ErrorKind::BrokenPipe, "DoQ connection driver closed"))?;
        reply_rx.await.map_err(|_| {
            io::Error::new(
                ErrorKind::ConnectionAborted,
                "DoQ query cancelled or closed",
            )
        })?
    }
}

/// DNS over QUIC (RFC 9250) upstream backed by `quiche` with persistent
/// multiplexed connection reuse.
pub(crate) struct DoqUpstream {
    address: SocketAddr,
    server_name: String,
    config: StdMutex<quiche::Config>,
    conn_slot: Mutex<Option<(u64, DoqConnHandle)>>,
    next_gen: AtomicU64,
}

impl DoqUpstream {
    async fn exchange(&self, host: &str, qtype: RecordType) -> Result<DnsResponse, ExchangeError> {
        // RFC 9250 §4.2.1 requires DNS Message ID 0 for DoQ queries.
        let query = encode_dns_query(0, host, qtype)?;
        let query_len = u16::try_from(query.len()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "DNS query exceeds 65535 bytes")
        })?;
        let mut framed_query = Vec::with_capacity(2 + query.len());
        framed_query.extend_from_slice(&query_len.to_be_bytes());
        framed_query.extend_from_slice(&query);

        let (used_gen, handle, was_cached) = self.get_or_connect().await?;
        match handle.send(framed_query.clone()).await {
            Ok(raw) => return decode_dns_response(&raw, 0, host, qtype),
            Err(error) if error.is_invalid_data() => return Err(error),
            Err(error) => {
                let mut slot = self.conn_slot.lock().await;
                if slot
                    .as_ref()
                    .is_some_and(|(generation, _)| *generation == used_gen)
                {
                    *slot = None;
                }
                if !was_cached {
                    return Err(error);
                }
            }
        }

        let (generation, handle, _) = self.get_or_connect().await?;
        let raw = match handle.send(framed_query).await {
            Ok(raw) => raw,
            Err(error) => {
                if !error.is_invalid_data() {
                    let mut slot = self.conn_slot.lock().await;
                    if slot.as_ref().is_some_and(|(g, _)| *g == generation) {
                        *slot = None;
                    }
                }
                return Err(error);
            }
        };
        decode_dns_response(&raw, 0, host, qtype)
    }

    async fn get_or_connect(&self) -> io::Result<(u64, DoqConnHandle, bool)> {
        let mut slot = self.conn_slot.lock().await;
        if let Some((generation, handle)) = slot.as_ref() {
            return Ok((*generation, handle.clone(), true));
        }
        let handle = self.connect().await?;
        let generation = self.next_gen.fetch_add(1, Ordering::Relaxed);
        *slot = Some((generation, handle.clone()));
        Ok((generation, handle, false))
    }

    async fn connect(&self) -> io::Result<DoqConnHandle> {
        let socket = UdpSocket::bind(bind_addr_for(self.address)).await?;
        socket.connect(self.address).await?;
        let local = socket.local_addr()?;

        let mut scid_bytes = [0_u8; 16];
        crate::crypto::rand_bytes(&mut scid_bytes)
            .map_err(|_| io::Error::other("system RNG failed for DoQ CID"))?;
        let scid = quiche::ConnectionId::from_ref(&scid_bytes);

        let expected_ip = self.server_name.parse::<IpAddr>().ok();
        let sni = expected_ip.is_none().then_some(self.server_name.as_str());
        let quic = {
            let mut config = self
                .config
                .lock()
                .map_err(|_| io::Error::other("DoQ config lock poisoned"))?;
            quiche::connect(sni, &scid, local, self.address, &mut config)
                .map_err(|error| io::Error::other(format!("DoQ connect failed: {error}")))?
        };

        let (tx, rx) = mpsc::channel(MAX_DOQ_IN_FLIGHT);
        let peer_addr = self.address;
        tokio::spawn(async move {
            run_doq_connection(quic, socket, local, peer_addr, expected_ip, rx).await;
        });
        Ok(DoqConnHandle { tx })
    }
}

fn shutdown_doq_stream(quic: &mut quiche::Connection, stream_id: u64) {
    let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Read, 0);
    let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Write, 0);
}

fn fail_doq_waiters(
    active: &mut FxHashMap<u64, DoqStreamState>,
    queued: &mut VecDeque<DoqPendingQuery>,
    make_err: impl Fn() -> io::Error,
) {
    for (_, state) in active.drain() {
        let _ = state.reply.send(Err(make_err().into()));
    }
    while let Some(pending) = queued.pop_front() {
        let _ = pending.reply.send(Err(make_err().into()));
    }
}

async fn run_doq_connection(
    mut quic: quiche::Connection,
    socket: UdpSocket,
    local: SocketAddr,
    peer: SocketAddr,
    expected_ip: Option<IpAddr>,
    mut rx: mpsc::Receiver<DoqPendingQuery>,
) {
    let mut out_buf = vec![0_u8; DOQ_QUIC_BUFFER_SIZE];
    let mut in_buf = vec![0_u8; 2048];
    let mut stream_chunk = vec![0_u8; 4096];
    let mut cert_verified = false;
    let mut next_stream_id: u64 = 0;
    let mut active: FxHashMap<u64, DoqStreamState> = FxHashMap::default();
    let mut queued: VecDeque<DoqPendingQuery> = VecDeque::new();
    let mut rx_closed = false;
    let mut last_activity = Instant::now();

    loop {
        if quic.is_established() {
            if !cert_verified {
                if let Some(ip) = expected_ip
                    && let Err(error) = verify_peer_ip_san(quic.peer_cert(), ip)
                {
                    let _ = quic.close(true, 0x0, b"");
                    flush_quiche_send(&mut quic, &socket, &mut out_buf).await;
                    let msg = error.to_string();
                    fail_doq_waiters(&mut active, &mut queued, || {
                        io::Error::new(ErrorKind::PermissionDenied, msg.clone())
                    });
                    return;
                }
                cert_verified = true;
            }

            // Drop cancelled queued queries before assigning stream IDs.
            queued.retain(|pending| !pending.reply.is_closed());
            while !queued.is_empty() && active.len() < MAX_DOQ_IN_FLIGHT {
                let pending = queued.pop_front().expect("checked non-empty");
                let stream_id = next_stream_id;
                let remaining = &pending.framed_query[..];
                match quic.stream_send(stream_id, remaining, true) {
                    Ok(n) => {
                        next_stream_id += 4;
                        active.insert(
                            stream_id,
                            DoqStreamState {
                                framed_query: pending.framed_query,
                                written: n,
                                resp_buf: Vec::new(),
                                reply: pending.reply,
                            },
                        );
                        last_activity = Instant::now();
                    }
                    Err(quiche::Error::Done) => {
                        next_stream_id += 4;
                        active.insert(
                            stream_id,
                            DoqStreamState {
                                framed_query: pending.framed_query,
                                written: 0,
                                resp_buf: Vec::new(),
                                reply: pending.reply,
                            },
                        );
                        last_activity = Instant::now();
                    }
                    Err(quiche::Error::StreamLimit) => {
                        queued.push_front(pending);
                        if active.is_empty() {
                            let _ = quic.close(true, 0x0, b"");
                            flush_quiche_send(&mut quic, &socket, &mut out_buf).await;
                            fail_doq_waiters(&mut active, &mut queued, || {
                                io::Error::new(
                                    ErrorKind::ConnectionReset,
                                    "DoQ stream limit exhausted",
                                )
                            });
                            return;
                        }
                        break;
                    }
                    Err(error) => {
                        let _ = pending.reply.send(Err(io::Error::other(format!(
                            "DoQ stream send failed: {error}"
                        ))
                        .into()));
                    }
                }
            }

            // Flush partially-sent requests and shut down streams whose callers left.
            let mut finished_streams = Vec::new();
            for (&stream_id, state) in &mut active {
                if state.reply.is_closed() {
                    shutdown_doq_stream(&mut quic, stream_id);
                    finished_streams.push(stream_id);
                    continue;
                }
                if state.written < state.framed_query.len() {
                    match quic.stream_send(stream_id, &state.framed_query[state.written..], true) {
                        Ok(n) => state.written += n,
                        Err(quiche::Error::Done) => {}
                        Err(error) => {
                            finished_streams.push(stream_id);
                            let _ = error;
                        }
                    }
                }
            }
            for stream_id in finished_streams {
                if let Some(state) = active.remove(&stream_id) {
                    let _ = state
                        .reply
                        .send(Err(io::Error::other("DoQ stream write failed").into()));
                }
            }

            // Drain all readable response streams.
            let readable: Vec<u64> = quic.readable().collect();
            for stream_id in readable {
                let mut outcome: Option<Result<Vec<u8>, ExchangeError>> = None;
                let mut orphan = false;
                if let Some(state) = active.get_mut(&stream_id) {
                    loop {
                        match quic.stream_recv(stream_id, &mut stream_chunk) {
                            Ok((len, fin)) => {
                                if state.resp_buf.len() + len > 2 + MAX_DNS_TCP_MESSAGE {
                                    shutdown_doq_stream(&mut quic, stream_id);
                                    outcome = Some(Err(io::Error::new(
                                        ErrorKind::InvalidData,
                                        "DoQ response exceeds 65535 bytes",
                                    )
                                    .into()));
                                    break;
                                }
                                state.resp_buf.extend_from_slice(&stream_chunk[..len]);
                                if state.resp_buf.len() >= 2 {
                                    let expected_len = usize::from(u16::from_be_bytes([
                                        state.resp_buf[0],
                                        state.resp_buf[1],
                                    ]));
                                    if expected_len < 12 {
                                        shutdown_doq_stream(&mut quic, stream_id);
                                        outcome = Some(Err(io::Error::new(
                                            ErrorKind::InvalidData,
                                            "DoQ response shorter than 12-byte header",
                                        )
                                        .into()));
                                        break;
                                    }
                                    if state.resp_buf.len() >= 2 + expected_len {
                                        outcome =
                                            Some(Ok(state.resp_buf[2..2 + expected_len].to_vec()));
                                        break;
                                    }
                                }
                                if fin {
                                    outcome = Some(Err(io::Error::new(
                                        ErrorKind::UnexpectedEof,
                                        "truncated DoQ DNS response",
                                    )
                                    .into()));
                                    break;
                                }
                            }
                            Err(quiche::Error::Done) => break,
                            Err(error) => {
                                outcome = Some(Err(io::Error::other(format!(
                                    "DoQ stream recv failed: {error}"
                                ))
                                .into()));
                                break;
                            }
                        }
                    }
                } else {
                    orphan = true;
                }
                if orphan {
                    while let Ok((len, fin)) = quic.stream_recv(stream_id, &mut stream_chunk) {
                        if len == 0 || fin {
                            break;
                        }
                    }
                } else if let Some(result) = outcome
                    && let Some(state) = active.remove(&stream_id)
                {
                    last_activity = Instant::now();
                    let _ = state.reply.send(result);
                }
            }
        }

        flush_quiche_send(&mut quic, &socket, &mut out_buf).await;

        if quic.is_closed() {
            fail_doq_waiters(&mut active, &mut queued, || {
                io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "DoQ connection closed before response completed",
                )
            });
            return;
        }

        if active.is_empty()
            && queued.is_empty()
            && (rx_closed || last_activity.elapsed() >= DOQ_IDLE_TIMEOUT)
        {
            let _ = quic.close(true, 0x0, b"");
            flush_quiche_send(&mut quic, &socket, &mut out_buf).await;
            return;
        }

        let idle_remaining = if active.is_empty() && queued.is_empty() {
            DOQ_IDLE_TIMEOUT.saturating_sub(last_activity.elapsed())
        } else {
            DOQ_IDLE_TIMEOUT
        };
        let wait = quic
            .timeout()
            .unwrap_or(Duration::from_millis(50))
            .min(idle_remaining);
        tokio::select! {
            recv = socket.recv(&mut in_buf) => {
                match recv {
                    Ok(len) => {
                        let info = quiche::RecvInfo { from: peer, to: local };
                        match quic.recv(&mut in_buf[..len], info) {
                            Ok(_) | Err(quiche::Error::Done) => {}
                            Err(error) => {
                                let msg = format!("DoQ QUIC packet error: {error}");
                                fail_doq_waiters(&mut active, &mut queued, || {
                                    io::Error::new(ErrorKind::ConnectionAborted, msg.clone())
                                });
                                return;
                            }
                        }
                    }
                    Err(error) => {
                        let msg = error.to_string();
                        fail_doq_waiters(&mut active, &mut queued, || {
                            io::Error::new(ErrorKind::ConnectionReset, msg.clone())
                        });
                        return;
                    }
                }
            }
            incoming = rx.recv(), if !rx_closed => {
                match incoming {
                    Some(query) => {
                        last_activity = Instant::now();
                        queued.push_back(query);
                    }
                    None => {
                        rx_closed = true;
                        if active.is_empty() && queued.is_empty() {
                            let _ = quic.close(true, 0x0, b"");
                            flush_quiche_send(&mut quic, &socket, &mut out_buf).await;
                            return;
                        }
                    }
                }
            }
            () = tokio::time::sleep(wait) => {
                quic.on_timeout();
            }
        }
    }
}

async fn flush_quiche_send(quic: &mut quiche::Connection, socket: &UdpSocket, out_buf: &mut [u8]) {
    while let Ok((len, _)) = quic.send(out_buf) {
        if socket.send(&out_buf[..len]).await.is_err() {
            break;
        }
    }
}

fn verify_peer_ip_san(peer_cert: Option<&[u8]>, expected_ip: IpAddr) -> io::Result<()> {
    let matched = peer_cert
        .and_then(|der| X509::from_der(der).ok())
        .and_then(|cert| cert.subject_alt_names())
        .is_some_and(|names| {
            names
                .iter()
                .filter_map(|name| name.ipaddress())
                .any(|bytes| match expected_ip {
                    IpAddr::V4(ip) => bytes == ip.octets(),
                    IpAddr::V6(ip) => bytes == ip.octets(),
                })
        });
    if !matched {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "DoQ server certificate does not match upstream IP SAN",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http1_header_parser_handles_non_utf8_age_and_enforces_framing() {
        let valid = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nAge: 42\r\nContent-Length: 12\r\nConnection: close";
        assert_eq!(
            parse_http1_response_headers(valid).unwrap(),
            Http1ResponseMeta {
                content_length: Some(12),
                chunked: false,
                http_age: HttpAge::Seconds(42),
            }
        );

        // RFC 9110 §5.5 obs-text (0xff) in Age skips cache without rejecting the response.
        let non_utf8_age =
            b"HTTP/1.1 200 OK\r\nAge: \xff\r\nContent-Length: 12\r\nConnection: close";
        assert_eq!(
            parse_http1_response_headers(non_utf8_age).unwrap(),
            Http1ResponseMeta {
                content_length: Some(12),
                chunked: false,
                http_age: HttpAge::Invalid,
            }
        );

        // Non-UTF-8 obs-text in an unrelated header preserves a valid Age header.
        let non_utf8_other =
            b"HTTP/1.1 200 OK\r\nX-Note: \xfe\xff\r\nAge: 15\r\nTransfer-Encoding: gzip, chunked";
        assert_eq!(
            parse_http1_response_headers(non_utf8_other).unwrap(),
            Http1ResponseMeta {
                content_length: None,
                chunked: true,
                http_age: HttpAge::Seconds(15),
            }
        );

        // Duplicate Age fails closed to Invalid without dropping the response.
        let dup_age = b"HTTP/1.1 200 OK\r\nAge: 1\r\nAge: 2\r\nContent-Length: 12";
        assert_eq!(
            parse_http1_response_headers(dup_age).unwrap().http_age,
            HttpAge::Invalid
        );

        // Malformed status lines, non-200, invalid names, CTL bytes, and bad/conflicting CL fail.
        for bad in [
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0".as_slice(),
            b"HTTP/2 200 OK\r\nContent-Length: 0".as_slice(),
            b"HTTP/1.1 20 OK\r\nContent-Length: 0".as_slice(),
            b"HTTP/1.1 200\tOK\r\nContent-Length: 0".as_slice(),
            b"HTTP/1.1 200 OK\r\nNoColonHere".as_slice(),
            b"HTTP/1.1 200 OK\r\nAge : 1".as_slice(),
            b"HTTP/1.1 200 OK\r\nAge: 1\x00".as_slice(),
            b"HTTP/1.1 200 OK\r\nAge: 1\x7f".as_slice(),
            b"HTTP/1.1 200 OK\r\nX-Bad: a\nb".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: abc".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 12".as_slice(),
        ] {
            assert_eq!(
                parse_http1_response_headers(bad).unwrap_err().kind(),
                ErrorKind::InvalidData,
                "bad={bad:?}"
            );
        }
    }
}
