// Configuration loading — TOML file + CLI overrides.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Top-level server configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub tls: TlsSection,
    #[serde(default)]
    pub quic: QuicSection,
    #[serde(default)]
    pub http2: Http2Section,
    #[serde(default)]
    pub tcp_proxy: TcpProxySection,
    #[serde(default)]
    pub udp_proxy: UdpProxySection,
    #[serde(default)]
    pub ip_proxy: IpProxySection,
    /// Optional loopback-only HTTP endpoint for health checks and Prometheus.
    #[serde(default)]
    pub observability: ObservabilitySection,
    /// Target DNS resolution policy and upstream resolvers.
    #[serde(default)]
    pub dns: DnsSection,
    /// Pre-registered clients, identified by their TLS client certificate key.
    ///
    /// Only consulted when a listener uses `auth.mode = "client_cert"`.
    /// Written as repeated `[[clients]]` tables.
    #[serde(default)]
    pub clients: Vec<ClientEntry>,
    /// Every socket this server listens on, written as repeated `[[listeners]]`
    /// tables.
    ///
    /// Separate listeners are what allow one process to serve two
    /// authentication modes at once — a listener's `auth.mode` fixes its TLS
    /// context, so Basic and client-certificate modes cannot share a socket.
    /// The field intentionally has no serde default: every configuration file
    /// must name at least one listener explicitly.
    pub listeners: Vec<ListenerSection>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    /// Default for connection and tunnel overrides. Also bounds initial Basic
    /// authentication and pending setup or response work.
    pub idle_timeout_secs: u64,
    /// Negotiated QUIC connection idle timeout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_idle_timeout_secs: Option<u64>,
    /// HTTP/2 connection inactivity when no request tasks remain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http2_connection_idle_timeout_secs: Option<u64>,
    /// Inactivity of an established CONNECT TCP tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_tunnel_idle_timeout_secs: Option<u64>,
    /// Inactivity of an established CONNECT-UDP tunnel, with a 120-second floor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_tunnel_idle_timeout_secs: Option<u64>,
    /// Inactivity of an established CONNECT-IP tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_tunnel_idle_timeout_secs: Option<u64>,
    pub max_connections: usize,
    /// Process-wide cap for live HTTP/2 and HTTP/3 connections admitted from
    /// one canonical source IP address.
    pub max_connections_per_ip: usize,
    /// Basic-auth requests from one source that may be running or waiting for
    /// Argon2 verification across every listener and transport.
    pub max_pending_auth_per_ip: usize,
    pub max_tunnels_per_connection: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TlsSection {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// Encrypted Client Hello for TLS 1.3 on every listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<EchSection>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EchSection {
    /// Inner SNI that the server certificate must cover.
    pub server_name: String,
    /// RFC 9934 PEM bundle with the active ECH private key and ECHConfigList.
    pub key_file: PathBuf,
    /// Previous bundles retained for decryption while published configs expire.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_key_files: Vec<PathBuf>,
}

/// How clients prove who they are.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// RFC 7617 Basic credentials, verified per request.
    #[default]
    Basic,
    /// A TLS client certificate, matched against the `[[clients]]` roster by
    /// public key during the TLS handshake.
    ClientCert,
}

/// HTTP transport carried by one listener.
///
/// HTTP/3 listens on UDP and remains the default. HTTP/2 listens on TCP/TLS
/// and carries HTTP Datagrams through reliable DATAGRAM capsules.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ListenerTransport {
    #[default]
    Http3,
    Http2,
}

/// When an HTTP/3 listener validates a client's address before allocating
/// connection state.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuicRetryMode {
    /// Accept tokenless Initial packets until the configured live-state
    /// threshold is reached, then require a valid Retry token.
    #[default]
    Adaptive,
    /// Always allocate immediately. Useful only on a trusted network or for a
    /// controlled latency comparison.
    Off,
    /// Require address validation for every new HTTP/3 connection.
    Always,
}

impl ListenerTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http3 => "http3",
            Self::Http2 => "http2",
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSection {
    /// Master switch. `false` disables authentication whatever `mode` says.
    pub enabled: bool,
    pub mode: AuthMode,
    /// Legacy configuration field, accepted but ignored. Basic authentication
    /// failures always use an empty 404; clients must send credentials on
    /// their first CONNECT request.
    pub stealth: bool,
    /// Legacy single-user spelling retained so existing configurations keep
    /// working. New configurations should use repeated
    /// `[[listeners.auth.users]]` tables instead.
    pub username: String,
    /// Legacy companion to [`username`](Self::username).
    pub password_hash: String,
    /// Basic credentials accepted by this listener.
    #[serde(default)]
    pub users: Vec<BasicUser>,
}

fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(value: &bool) -> bool {
    *value
}

/// One Basic-auth principal and optional per-account governance rules.
#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BasicUser {
    pub username: String,
    pub password_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_tcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tunnels: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_targets: Option<TargetRestrictionSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_targets: Option<TargetRestrictionSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_targets: Option<IpTargetRestrictionSection>,
}

impl Default for BasicUser {
    fn default() -> Self {
        Self {
            username: String::new(),
            password_hash: String::new(),
            account_id: None,
            enabled: true,
            allow_tcp: None,
            allow_udp: None,
            allow_ip: None,
            max_tunnels: None,
            tcp_targets: None,
            udp_targets: None,
            ip_targets: None,
        }
    }
}

impl std::fmt::Debug for BasicUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicUser")
            .field("username", &self.username)
            .field("account_id", &self.account_id)
            .field(
                "password_hash",
                &if self.password_hash.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("enabled", &self.enabled)
            .field("allow_tcp", &self.allow_tcp)
            .field("allow_udp", &self.allow_udp)
            .field("allow_ip", &self.allow_ip)
            .field("max_tunnels", &self.max_tunnels)
            .field("tcp_targets", &self.tcp_targets)
            .field("udp_targets", &self.udp_targets)
            .field("ip_targets", &self.ip_targets)
            .finish()
    }
}

impl std::fmt::Debug for AuthSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSection")
            .field("enabled", &self.enabled)
            .field("mode", &self.mode)
            .field("stealth", &self.stealth_enabled())
            .field("username", &self.username)
            .field(
                "password_hash",
                &if self.password_hash.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("users", &self.users)
            .finish()
    }
}

impl AuthSection {
    /// Whether Basic credentials are required on every CONNECT request.
    pub fn basic_enabled(&self) -> bool {
        self.enabled && self.mode == AuthMode::Basic
    }

    /// Whether a client certificate is required to complete the handshake.
    pub fn client_cert_enabled(&self) -> bool {
        self.enabled && self.mode == AuthMode::ClientCert
    }

    /// Whether failed Basic authorization should resemble an ordinary 404.
    pub fn stealth_enabled(&self) -> bool {
        self.basic_enabled()
    }

    /// Canonical display label for this listener's effective authentication mode.
    pub fn label(&self) -> &'static str {
        if self.client_cert_enabled() {
            "client_cert"
        } else if self.basic_enabled() {
            "basic"
        } else {
            "disabled"
        }
    }

    /// Configured Basic entries, preserving legacy scalar fields.
    pub fn effective_basic_user_entries(&self) -> Vec<BasicUser> {
        if self.users.is_empty() {
            vec![BasicUser {
                username: self.username.clone(),
                password_hash: self.password_hash.clone(),
                ..BasicUser::default()
            }]
        } else {
            self.users.clone()
        }
    }

    /// Configured Basic username/hash pairs, preserving legacy scalar fields.
    pub fn effective_basic_users(&self) -> Vec<(&str, &str)> {
        if self.users.is_empty() {
            vec![(self.username.as_str(), self.password_hash.as_str())]
        } else {
            self.users
                .iter()
                .map(|user| (user.username.as_str(), user.password_hash.as_str()))
                .collect()
        }
    }
}

/// One listening socket.
///
/// `listen_addr` has no default on purpose: an omitted address would otherwise
/// silently become `0.0.0.0:443` and collide with whichever listener meant to
/// take that port.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ListenerSection {
    pub listen_addr: SocketAddr,
    /// `http3` binds UDP; `http2` binds TCP/TLS. The default preserves
    /// configurations written before HTTP/2 support was added.
    #[serde(default)]
    pub transport: ListenerTransport,
    /// Independent event loops for this listener. Each shard owns a
    /// `SO_REUSEPORT` socket and a disjoint share of the connections. `0` means
    /// one per available core and is accepted only for a single listener.
    #[serde(default = "default_listener_shards")]
    pub shards: usize,
    /// Optional HTTP/3 packet-size ceiling for this listener. When absent,
    /// `quic.max_datagram_size` remains the process-wide default. A listener
    /// override lets a relay/low-MTU endpoint use 1200 without penalising
    /// ordinary single-hop listeners.
    #[serde(default)]
    pub max_datagram_size: Option<usize>,
    #[serde(default)]
    pub tcp_targets: Option<TargetRestrictionSection>,
    #[serde(default)]
    pub udp_targets: Option<TargetRestrictionSection>,
    /// Authentication for this listener. Required so a socket's trust boundary
    /// is never inherited from a distant part of the file.
    pub auth: AuthSection,
}

/// Additional restrictions on a listener or account's globally permitted destinations.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TargetRestrictionSection {
    pub allow_targets: Option<Vec<String>>,
    pub deny_targets: Vec<String>,
    pub allow_ports: Option<Vec<u16>>,
}

/// Additional CIDR restrictions for CONNECT-IP traffic (destination IP only).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct IpTargetRestrictionSection {
    pub allow_targets: Option<Vec<String>>,
    pub deny_targets: Vec<String>,
}

fn default_listener_shards() -> usize {
    1
}

/// A validated listener with `shards = 0` resolved to an explicit count.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedListener {
    pub listen_addr: SocketAddr,
    pub transport: ListenerTransport,
    pub shards: usize,
    pub max_datagram_size: Option<usize>,
    pub tcp_targets: Option<crate::policy::TargetRestrictions>,
    pub udp_targets: Option<crate::policy::TargetRestrictions>,
    pub auth: AuthSection,
}

impl ResolvedListener {
    pub fn effective_quic_max_datagram_size(&self, default: usize) -> usize {
        self.max_datagram_size.unwrap_or(default)
    }
}

/// One pre-registered client.
///
/// The operator records the public key here and distributes the private key
/// through a separate, confidential channel.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ClientEntry {
    /// Label used in logs. Optional, but makes the logs readable.
    pub name: String,
    /// The client's ECDSA P-256 public key, as base64 SubjectPublicKeyInfo DER
    /// or a `-----BEGIN PUBLIC KEY-----` PEM block.
    pub public_key: String,
    /// Fixed IPv4 handed to this client's CONNECT-IP tunnels. Must fall inside
    /// `ip_proxy.ipv4_pool`.
    ///
    /// Peers that configure addresses out of band need this assignment to
    /// match the tunnel interface address used for source validation.
    pub ipv4: Option<String>,
    /// Fixed IPv6, inside `ip_proxy.ipv6_pool`.
    pub ipv6: Option<String>,
    /// Whether this client identity may authenticate and hold tunnels.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_tcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tunnels: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_targets: Option<TargetRestrictionSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_targets: Option<TargetRestrictionSection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_targets: Option<IpTargetRestrictionSection>,
}

impl Default for ClientEntry {
    fn default() -> Self {
        Self {
            name: String::new(),
            public_key: String::new(),
            ipv4: None,
            ipv6: None,
            enabled: true,
            allow_tcp: None,
            allow_udp: None,
            allow_ip: None,
            max_tunnels: None,
            tcp_targets: None,
            udp_targets: None,
            ip_targets: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct QuicSection {
    pub max_datagram_size: usize,
    pub initial_max_streams_bidi: u64,
    pub enable_dgram: bool,
    /// Use UDP segmentation offload for QUIC sends when Linux supports it.
    /// This is opt-in because some virtual NIC egress paths silently drop
    /// otherwise valid GSO super-packets.
    pub enable_udp_gso: bool,
    /// Use UDP generic receive offload for QUIC receives when Linux supports it.
    pub enable_udp_gro: bool,
    /// Use Linux `io_uring` for HTTP/3 shard packet and target-UDP I/O when
    /// supported by the host kernel. Falls back automatically when unavailable.
    pub enable_io_uring: bool,
    /// Requested SO_RCVBUF bytes per QUIC shard socket. Defaults to 8 MiB.
    /// Zero keeps the OS default.
    pub udp_recv_buffer_size: usize,
    /// Requested SO_SNDBUF bytes per QUIC shard socket. Defaults to 8 MiB.
    /// Zero keeps the OS default.
    pub udp_send_buffer_size: usize,
    /// Congestion control algorithm: `cubic`, `reno`, or `bbr2`.
    pub cc_algorithm: String,
    /// Optional upper rate for the BBR2 QUIC pacer, in megabits per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pacing_rate_mbps: Option<std::num::NonZeroU64>,
    /// Initial congestion window, in packets.
    pub initial_congestion_window_packets: usize,
    /// Connection-level flow control credit advertised at handshake, in bytes.
    pub initial_max_data: u64,
    /// Per-stream flow control credit advertised at handshake, in bytes.
    ///
    /// This is the window a single CONNECT stream starts with, so it caps
    /// per-stream throughput at `initial_max_stream_data / RTT` until
    /// autotuning grows it toward `max_stream_window`.
    pub initial_max_stream_data: u64,
    /// Ceiling for connection flow-control autotuning, in bytes.
    pub max_connection_window: u64,
    /// Ceiling for per-stream flow-control autotuning, in bytes.
    pub max_stream_window: u64,
    /// QUIC DATAGRAM receive queue depth, in datagrams.
    ///
    /// Datagrams are never retransmitted, so a deeper queue trades added
    /// latency under load for fewer drops during bursts.
    pub dgram_recv_queue_len: usize,
    /// QUIC DATAGRAM send queue depth, in datagrams.
    pub dgram_send_queue_len: usize,
    /// Probe for a larger path MTU than the conservative initial packet size.
    ///
    /// Probes stop at `max_datagram_size`, so this only pays off when that
    /// value is also raised above the path MTU the server would otherwise
    /// assume (for example to 1500 on a network known to carry it).
    pub discover_pmtu: bool,
    /// Maximum consecutive DPLPMTUD probe failures before narrowing the active
    /// MTU bound (RFC 8899 §5.1.2, `1..=10`).
    pub pmtud_max_probes: u8,
    /// Stateless address-validation policy for new HTTP/3 connections.
    pub retry_mode: QuicRetryMode,
    /// In adaptive mode, tokenless Initial packets stop allocating state when
    /// this many connections are already live on the receiving shard.
    pub retry_connection_threshold: usize,
    /// Lifetime of an authenticated Retry token.
    pub retry_token_ttl_secs: u64,
}

/// HTTP/2 flow-control and resource limits.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Http2Section {
    /// Receive credit advertised for each request stream.
    pub initial_stream_window: u32,
    /// Receive credit advertised for the whole connection.
    pub initial_connection_window: u32,
    /// Maximum simultaneous streams accepted on one connection.
    pub max_concurrent_streams: u32,
    /// Maximum uncompressed request header list size.
    pub max_header_list_size: u32,
    /// Per-stream response bytes the h2 implementation may buffer.
    pub max_send_buffer_size: usize,
    /// Connection-level allowance for queued small DATA-frame overhead.
    ///
    /// CONNECT-IP clients commonly put one small inner TCP ACK in each DATA
    /// frame. The generic h2 default is intentionally tiny and can mistake a
    /// legitimate packet burst for abusive framing before the tunnel task gets
    /// scheduled to consume it.
    pub data_frame_budget: usize,
    /// Largest UDP payload accepted in a CONNECT-UDP DATAGRAM capsule.
    pub max_datagram_size: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct UdpProxySection {
    pub enabled: bool,
    /// Enable `CONNECT-UDP Bind` (`draft-ietf-masque-connect-udp-listen`).
    pub enable_bind: bool,
    /// Maximum active compression contexts permitted per bound UDP tunnel.
    pub bind_max_contexts: usize,
    /// Public IPv4/IPv6 addresses advertised in `Proxy-Public-Address`.
    /// When omitted, non-unspecified listener addresses are used per family.
    pub bind_public_addresses: Vec<std::net::IpAddr>,
    /// Local host interface IPv4/IPv6 addresses used to bind outgoing sockets
    /// when `bind_public_addresses` advertises NAT-translated external addresses.
    pub bind_local_addresses: Vec<std::net::IpAddr>,
    /// Total deadline for DNS resolution and target socket setup.
    pub connect_timeout_secs: u64,
    /// Include RFC 9209 error categories on authenticated setup failures.
    pub include_proxy_status: bool,
    pub uri_template: String,
    pub allow_targets: Vec<String>,
    pub deny_targets: Vec<String>,
    /// Use UDP segmentation offload when relaying large client datagrams to
    /// targets on Linux. Kept separate from the outer QUIC socket because the
    /// two egress paths can have different offload support.
    pub enable_udp_gso: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TcpProxySection {
    pub enabled: bool,
    /// Include RFC 9209 error categories on authenticated setup failures.
    pub include_proxy_status: bool,
    pub connect_timeout_secs: u64,
    pub allow_targets: Vec<String>,
    pub deny_targets: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IpProxySection {
    pub enabled: bool,
    /// Destination policy for client IP packets, independent of TCP/UDP proxies.
    pub allow_targets: Vec<String>,
    pub deny_targets: Vec<String>,
    /// Fail startup if enabled CONNECT-IP cannot create its TUN device.
    /// Defaults to best-effort so CONNECT and CONNECT-UDP can still run.
    pub require_tun: bool,
    /// Server-side path/query template for standard `connect-ip` requests.
    /// Whole-segment scope variables and explicit/optional query variables
    /// are supported; `cf-connect-ip` retains its deployed URI behavior.
    pub uri_template: String,
    /// Accepted `:protocol` values for an Extended CONNECT IP request.
    ///
    /// RFC 9484 registers `connect-ip`. The legacy protocol uses
    /// `cf-connect-ip` instead, and clients written against it send only that,
    /// so both are accepted by default; an RFC client never sends the latter.
    pub connect_protocols: Vec<String>,
    pub tun_name: String,
    pub tun_mtu: usize,
    /// Open the TUN device with `IFF_VNET_HDR` so the kernel can hand over a
    /// whole GSO aggregate per read and accept one per write (Linux only).
    ///
    /// This changes the wire format on the device fd, so it is all-or-nothing;
    /// the server switches both directions together when the kernel accepts it.
    pub tun_offload: bool,
    pub ipv4_pool: String,
    pub ipv6_pool: String,
}

/// Operational HTTP endpoint, disabled when `listen_addr` is absent.
///
/// Metrics contain deployment and traffic information and have no
/// authentication layer of their own, so validation permits only a loopback
/// address. Operators can use a local Prometheus agent or an SSH tunnel when a
/// collector does not run on the same host.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ObservabilitySection {
    pub listen_addr: Option<SocketAddr>,
}

/// How target hostnames are resolved into IP addresses.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Non-blocking, cancel-safe async DNS client supporting UDP, TCP, DoT, DoH, and DoQ.
    #[default]
    Async,
    /// Legacy blocking OS `getaddrinfo` pool.
    System,
}

impl DnsMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Async => "async",
            Self::System => "system",
        }
    }
}

/// Address-family ordering and filtering for target DNS answers.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsIpStrategy {
    #[default]
    Ipv6First,
    Ipv4First,
    Ipv4Only,
    Ipv6Only,
}

impl DnsIpStrategy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ipv6First => "ipv6_first",
            Self::Ipv4First => "ipv4_first",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }
}

/// Supported upstream DNS transport protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

impl DnsProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }
}

/// Target DNS resolver configuration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DnsSection {
    pub mode: DnsMode,
    pub ip_strategy: DnsIpStrategy,
    pub query_timeout_secs: u64,
    pub max_concurrent_lookups: usize,
    pub use_hosts_file: bool,
    /// Maximum cached `(name, qtype)` entries shared across all listeners (`0` disables caching).
    pub cache_max_entries: usize,
    /// Upper bound in seconds for positive cached answers (`1..=86400`).
    pub cache_max_ttl_secs: u64,
    /// Upper bound in seconds for negative (`NXDOMAIN` / NODATA) cached answers (`0` disables).
    pub cache_negative_ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub upstreams: Vec<String>,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv6First,
            query_timeout_secs: 3,
            max_concurrent_lookups: 128,
            use_hosts_file: true,
            cache_max_entries: 4096,
            cache_max_ttl_secs: 300,
            cache_negative_ttl_secs: 30,
            ca_cert_path: None,
            upstreams: Vec::new(),
        }
    }
}

/// A parsed, validated upstream DNS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsUpstream {
    pub protocol: DnsProtocol,
    pub address: SocketAddr,
    pub server_name: Option<String>,
    pub path: Option<String>,
}

/// Parse one configured `dns.upstreams` entry.
///
/// Upstream authorities must use an IPv4 or bracketed IPv6 literal (not a
/// hostname) to prevent recursive DNS lookups during resolver bootstrap.
/// Encrypted upstreams (`tls://`, `https://`, `quic://`) may append
/// `#<server_name>` for TLS SNI and certificate hostname verification.
pub fn parse_dns_upstream(raw: &str) -> Result<DnsUpstream, String> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(
            "DNS upstream must be non-empty without whitespace or control characters".into(),
        );
    }

    let (main, fragment) = match raw.split_once('#') {
        Some((head, frag)) => {
            if frag.is_empty() || frag.contains('/') || frag.contains('?') {
                return Err(format!(
                    "DNS upstream '{raw}' has an invalid #server_name fragment"
                ));
            }
            (head, Some(frag))
        }
        None => (raw, None),
    };

    let (protocol, default_port, authority, path) = if let Some((scheme, rest)) =
        main.split_once("://")
    {
        let (protocol, default_port) = match scheme {
            "udp" => (DnsProtocol::Udp, 53_u16),
            "tcp" => (DnsProtocol::Tcp, 53_u16),
            "tls" => (DnsProtocol::Dot, 853_u16),
            "https" => (DnsProtocol::Doh, 443_u16),
            "quic" => (DnsProtocol::Doq, 853_u16),
            _ => {
                return Err(format!(
                    "unsupported DNS upstream scheme '{scheme}' in '{raw}'; expected udp, tcp, tls, https, or quic"
                ));
            }
        };

        let (authority, path_suffix) = match rest.split_once('/') {
            Some((auth, suffix)) => (auth, Some(suffix)),
            None => (rest, None),
        };

        let path = match (protocol, path_suffix) {
            (DnsProtocol::Doh, None) => Some("/dns-query".to_string()),
            (DnsProtocol::Doh, Some(suffix)) => {
                if suffix.contains('?') {
                    return Err(format!(
                        "DNS upstream '{raw}' must not include a query string in the DoH path"
                    ));
                }
                let normalized = format!("/{suffix}");
                if !normalized.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(format!("DNS upstream '{raw}' has an invalid DoH path"));
                }
                Some(normalized)
            }
            (_, Some(_)) => {
                return Err(format!(
                    "DNS upstream '{raw}' must not include a path for {}",
                    protocol.label()
                ));
            }
            (_, None) => None,
        };

        if matches!(protocol, DnsProtocol::Udp | DnsProtocol::Tcp) && fragment.is_some() {
            return Err(format!(
                "DNS upstream '{raw}' cannot use #server_name with plain {}",
                protocol.label()
            ));
        }

        (protocol, default_port, authority, path)
    } else {
        if fragment.is_some() || main.contains('/') || main.contains('?') {
            return Err(format!(
                "bare DNS upstream '{raw}' must be an IP or IP:port literal"
            ));
        }
        (DnsProtocol::Udp, 53_u16, main, None)
    };

    let address = parse_upstream_socket_addr(authority, default_port, raw)?;
    if address.port() == 0 {
        return Err(format!("DNS upstream '{raw}' must use a non-zero port"));
    }
    if address.ip().to_canonical().is_unspecified() {
        return Err(format!(
            "DNS upstream '{raw}' must not use an unspecified IP address"
        ));
    }

    let server_name = match fragment {
        Some(name) => {
            if let Ok(ip) = name.parse::<std::net::IpAddr>() {
                if ip.to_canonical().is_unspecified() {
                    return Err(format!(
                        "DNS upstream '{raw}' #server_name must not be an unspecified IP"
                    ));
                }
                Some(ip.to_string())
            } else {
                let normalized = crate::dns::normalize_dns_name(name).map_err(|_| {
                    format!("DNS upstream '{raw}' has an invalid #server_name '{name}'")
                })?;
                Some(normalized)
            }
        }
        None => None,
    };

    Ok(DnsUpstream {
        protocol,
        address,
        server_name,
        path,
    })
}

fn parse_upstream_socket_addr(
    authority: &str,
    default_port: u16,
    raw: &str,
) -> Result<SocketAddr, String> {
    if authority.is_empty() {
        return Err(format!("DNS upstream '{raw}' is missing an IP address"));
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = authority.parse::<std::net::IpAddr>() {
        // Bare unbracketed IPv6 with an explicit port is already rejected by SocketAddr;
        // unbracketed bare IPv6 like `2606:4700::1111` is accepted only for bare UDP,
        // while URI authorities use RFC 3986 `[IPv6]` syntax.
        if ip.is_ipv6() && raw.contains("://") {
            return Err(format!(
                "IPv6 URI authority in DNS upstream '{raw}' must be bracketed as [addr]"
            ));
        }
        return Ok(SocketAddr::new(ip, default_port));
    }
    if let Some(inner) = authority
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<std::net::IpAddr>()
        && ip.is_ipv6()
    {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!(
        "DNS upstream '{raw}' must specify an IP literal (not a hostname); for TLS verification append #<server_name>, e.g. \"https://1.1.1.1/dns-query#cloudflare-dns.com\""
    ))
}

// ── Defaults ──────────────────────────────────────────────────────────

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server: ServerSection::default(),
            tls: TlsSection::default(),
            quic: QuicSection::default(),
            http2: Http2Section::default(),
            tcp_proxy: TcpProxySection::default(),
            udp_proxy: UdpProxySection::default(),
            ip_proxy: IpProxySection::default(),
            observability: ObservabilitySection::default(),
            dns: DnsSection::default(),
            clients: Vec::new(),
            listeners: vec![ListenerSection {
                listen_addr: "0.0.0.0:443".parse().unwrap(),
                transport: ListenerTransport::Http3,
                shards: default_listener_shards(),
                max_datagram_size: None,
                tcp_targets: None,
                udp_targets: None,
                auth: AuthSection::default(),
            }],
        }
    }
}

impl ServerSection {
    pub(crate) fn quic_idle_timeout_secs(&self) -> u64 {
        self.quic_idle_timeout_secs
            .unwrap_or(self.idle_timeout_secs)
    }

    pub(crate) fn http2_connection_idle_timeout(&self) -> Duration {
        Duration::from_secs(
            self.http2_connection_idle_timeout_secs
                .unwrap_or(self.idle_timeout_secs),
        )
    }

    pub(crate) fn tcp_tunnel_idle_timeout(&self) -> Duration {
        Duration::from_secs(
            self.tcp_tunnel_idle_timeout_secs
                .unwrap_or(self.idle_timeout_secs),
        )
    }

    pub(crate) fn udp_tunnel_idle_timeout(&self) -> Duration {
        Duration::from_secs(
            self.udp_tunnel_idle_timeout_secs
                .unwrap_or(self.idle_timeout_secs),
        )
    }

    pub(crate) fn ip_tunnel_idle_timeout(&self) -> Duration {
        Duration::from_secs(
            self.ip_tunnel_idle_timeout_secs
                .unwrap_or(self.idle_timeout_secs),
        )
    }
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            // Comfortably above the 30s keepalive period MASQUE VPN clients
            // commonly default to, so a tunnel that is merely quiet does not
            // race its own keepalive to the timeout.
            idle_timeout_secs: 60,
            quic_idle_timeout_secs: None,
            http2_connection_idle_timeout_secs: None,
            tcp_tunnel_idle_timeout_secs: None,
            udp_tunnel_idle_timeout_secs: None,
            ip_tunnel_idle_timeout_secs: None,
            max_connections: 10_000,
            max_connections_per_ip: 64,
            max_pending_auth_per_ip: 8,
            max_tunnels_per_connection: 100,
        }
    }
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::from("certs/server.crt"),
            key_path: PathBuf::from("certs/server.key"),
            ech: None,
        }
    }
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            // Fail closed in Server::bind until an operator configures
            // credentials or explicitly opts out for a private test setup.
            enabled: true,
            mode: AuthMode::Basic,
            stealth: false,
            username: String::new(),
            password_hash: String::new(),
            users: Vec::new(),
        }
    }
}

impl Default for QuicSection {
    fn default() -> Self {
        Self {
            max_datagram_size: 1350,
            initial_max_streams_bidi: 128,
            enable_dgram: true,
            // Some virtual NICs advertise UDP GSO but silently drop the
            // resulting super-packets on their external path. Keep GSO
            // opt-in until an operator has verified the actual egress path.
            enable_udp_gso: false,
            enable_udp_gro: true,
            enable_io_uring: true,
            udp_recv_buffer_size: 8 * 1024 * 1024,
            udp_send_buffer_size: 8 * 1024 * 1024,
            // BBR2 can improve cold-connection throughput on long, lossy
            // paths. Operators can explicitly select CUBIC for their workload.
            cc_algorithm: "bbr2".into(),
            max_pacing_rate_mbps: None,
            initial_congestion_window_packets: 32,
            initial_max_data: 16 * 1024 * 1024,
            initial_max_stream_data: 4 * 1024 * 1024,
            // quiche's own autotuning ceilings, restated so they are visible
            // and tunable alongside the initial windows.
            max_connection_window: 24 * 1024 * 1024,
            max_stream_window: 16 * 1024 * 1024,
            dgram_recv_queue_len: 2048,
            dgram_send_queue_len: 2048,
            discover_pmtu: false,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            retry_mode: QuicRetryMode::Adaptive,
            retry_connection_threshold: 64,
            retry_token_ttl_secs: 30,
        }
    }
}

impl Default for Http2Section {
    fn default() -> Self {
        Self {
            initial_stream_window: 1024 * 1024,
            initial_connection_window: 16 * 1024 * 1024,
            max_concurrent_streams: 128,
            max_header_list_size: 8 * 1024,
            max_send_buffer_size: 256 * 1024,
            // Enough for a TLS read containing thousands of packet-sized DATA
            // frames, while retaining h2's connection-level abuse bound.
            data_frame_budget: 256 * 1024,
            // RFC 9298 caps a context-zero UDP payload at 65,527 bytes.
            max_datagram_size: 65_527,
        }
    }
}

impl Default for UdpProxySection {
    fn default() -> Self {
        Self {
            enabled: true,
            enable_bind: false,
            bind_max_contexts: crate::tunnel::udp_bind::state::DEFAULT_BIND_MAX_CONTEXTS,
            bind_public_addresses: Vec::new(),
            bind_local_addresses: Vec::new(),
            connect_timeout_secs: 10,
            include_proxy_status: false,
            uri_template: "/.well-known/masque/udp/{target_host}/{target_port}/".into(),
            allow_targets: vec!["0.0.0.0/0".into()],
            deny_targets: default_deny_targets(),
            enable_udp_gso: false,
        }
    }
}

impl Default for TcpProxySection {
    fn default() -> Self {
        Self {
            enabled: true,
            include_proxy_status: false,
            connect_timeout_secs: 10,
            allow_targets: vec!["0.0.0.0/0".into(), "::/0".into()],
            deny_targets: default_deny_targets(),
        }
    }
}

impl Default for IpProxySection {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_targets: vec!["0.0.0.0/0".into(), "::/0".into()],
            deny_targets: default_deny_targets(),
            require_tun: false,
            uri_template: "/.well-known/masque/ip/{target}/{ipproto}/".into(),
            connect_protocols: vec!["connect-ip".into(), "cf-connect-ip".into()],
            tun_name: "masque0".into(),
            tun_mtu: 1280,
            tun_offload: true,
            ipv4_pool: "10.89.0.0/16".into(),
            ipv6_pool: "fd00:abcd::/64".into(),
        }
    }
}

fn default_deny_targets() -> Vec<String> {
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Parse a TOML string into a [`ServerConfig`].
pub fn parse_toml(toml_str: &str) -> Result<ServerConfig, toml::de::Error> {
    toml::from_str(toml_str)
}

#[cfg(test)]
mod tests {

    #[test]
    fn idle_timeout_overrides_inherit_legacy_values_independently() {
        let server: ServerSection = toml::from_str("idle_timeout_secs = 95").unwrap();
        assert_eq!(server.quic_idle_timeout_secs(), 95);
        assert_eq!(server.http2_connection_idle_timeout().as_secs(), 95);
        assert_eq!(server.tcp_tunnel_idle_timeout().as_secs(), 95);
        assert_eq!(server.udp_tunnel_idle_timeout().as_secs(), 95);
        assert_eq!(server.ip_tunnel_idle_timeout().as_secs(), 95);

        let server: ServerSection = toml::from_str(
            "idle_timeout_secs = 95\nquic_idle_timeout_secs = 10\nhttp2_connection_idle_timeout_secs = 20\n             tcp_tunnel_idle_timeout_secs = 30\nudp_tunnel_idle_timeout_secs = 120\nip_tunnel_idle_timeout_secs = 40",
        ).unwrap();
        assert_eq!(server.quic_idle_timeout_secs(), 10);
        assert_eq!(server.http2_connection_idle_timeout().as_secs(), 20);
        assert_eq!(server.tcp_tunnel_idle_timeout().as_secs(), 30);
        assert_eq!(server.udp_tunnel_idle_timeout().as_secs(), 120);
        assert_eq!(server.ip_tunnel_idle_timeout().as_secs(), 40);
    }

    use super::*;

    const DISABLED_LISTENER: &str = r#"
[[listeners]]
listen_addr = "127.0.0.1:8443"

[listeners.auth]
enabled = false
"#;

    fn parse_with_listener(toml: &str) -> ServerConfig {
        parse_toml(&format!("{toml}\n{DISABLED_LISTENER}")).unwrap()
    }

    #[test]
    fn defaults_are_sensible() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.server.idle_timeout_secs, 60);
        assert!(cfg.clients.is_empty());
        assert_eq!(cfg.listeners.len(), 1);
        assert_eq!(cfg.listeners[0].listen_addr.port(), 443);
        assert_eq!(cfg.listeners[0].transport, ListenerTransport::Http3);
        assert_eq!(cfg.listeners[0].shards, 1);
        assert!(cfg.listeners[0].auth.basic_enabled());
        assert!(!cfg.listeners[0].auth.client_cert_enabled());
        assert!(cfg.listeners[0].auth.username.is_empty());
        assert!(cfg.listeners[0].auth.password_hash.is_empty());
        assert!(cfg.quic.enable_dgram);
        assert!(!cfg.quic.enable_udp_gso);
        assert!(cfg.quic.enable_udp_gro);
        assert!(cfg.quic.enable_io_uring);
        assert_eq!(cfg.quic.udp_recv_buffer_size, 8 * 1024 * 1024);
        assert_eq!(cfg.quic.udp_send_buffer_size, 8 * 1024 * 1024);
        assert_eq!(cfg.quic.cc_algorithm, "bbr2");
        assert_eq!(cfg.quic.max_pacing_rate_mbps, None);
        assert!(cfg.quic.initial_max_stream_data <= cfg.quic.max_stream_window);
        assert!(cfg.quic.initial_max_data <= cfg.quic.max_connection_window);
        assert!(!cfg.quic.discover_pmtu);
        assert_eq!(cfg.quic.pmtud_max_probes, 3);
        assert_eq!(cfg.http2.data_frame_budget, 256 * 1024);
        assert!(cfg.tcp_proxy.enabled);
        assert_eq!(cfg.tcp_proxy.connect_timeout_secs, 10);
        assert!(cfg.udp_proxy.enabled);
        assert!(!cfg.udp_proxy.enable_bind);
        assert_eq!(cfg.udp_proxy.bind_max_contexts, 64);
        assert!(cfg.udp_proxy.bind_public_addresses.is_empty());
        assert!(cfg.udp_proxy.bind_local_addresses.is_empty());
        assert_eq!(cfg.udp_proxy.connect_timeout_secs, 10);
        assert!(cfg.ip_proxy.enabled);
        assert!(!cfg.ip_proxy.require_tun);
        assert_eq!(cfg.ip_proxy.tun_mtu, 1280);
        assert_eq!(cfg.observability.listen_addr, None);
        // The legacy identifier is accepted out of the box; an
        // RFC 9484 client never sends it, so this costs nothing.
        assert_eq!(
            cfg.ip_proxy.connect_protocols,
            vec!["connect-ip", "cf-connect-ip"]
        );
    }

    #[test]
    fn configuration_file_requires_listeners() {
        let error = parse_toml("").unwrap_err().to_string();
        assert!(error.contains("listeners"), "unexpected error: {error}");
    }

    #[test]
    fn parse_partial_server_section() {
        let cfg = parse_with_listener(
            r#"
[server]
idle_timeout_secs = 75
"#,
        );
        assert_eq!(cfg.server.idle_timeout_secs, 75);
        // Other fields keep defaults
        assert_eq!(cfg.server.max_connections, 10_000);
        assert_eq!(cfg.server.max_connections_per_ip, 64);
        assert_eq!(cfg.server.max_pending_auth_per_ip, 8);
    }

    #[test]
    fn parse_tls_section() {
        let cfg = parse_with_listener(
            r#"
[tls]
cert_path = "/etc/masque/cert.pem"
key_path = "/etc/masque/key.pem"
"#,
        );
        assert_eq!(cfg.tls.cert_path, PathBuf::from("/etc/masque/cert.pem"));
        assert_eq!(cfg.tls.key_path, PathBuf::from("/etc/masque/key.pem"));
    }

    #[test]
    fn parse_quic_retry_policy() {
        let cfg = parse_with_listener(
            r#"
[quic]
retry_mode = "always"
retry_connection_threshold = 128
retry_token_ttl_secs = 15
"#,
        );
        assert_eq!(cfg.quic.retry_mode, QuicRetryMode::Always);
        assert_eq!(cfg.quic.retry_connection_threshold, 128);
        assert_eq!(cfg.quic.retry_token_ttl_secs, 15);
    }

    #[test]
    fn quic_socket_buffer_defaults_and_overrides_apply_per_direction() {
        const DEFAULT_BYTES: usize = 8 * 1024 * 1024;
        for (toml, recv, send) in [
            ("", DEFAULT_BYTES, DEFAULT_BYTES),
            ("[quic]", DEFAULT_BYTES, DEFAULT_BYTES),
            ("[quic]\nudp_recv_buffer_size = 0", 0, DEFAULT_BYTES),
            (
                "[quic]\nudp_send_buffer_size = 4194304",
                DEFAULT_BYTES,
                4 * 1024 * 1024,
            ),
            (
                "[quic]\nudp_recv_buffer_size = 2097152\nudp_send_buffer_size = 0",
                2 * 1024 * 1024,
                0,
            ),
        ] {
            let cfg = parse_with_listener(toml);
            assert_eq!(cfg.quic.udp_recv_buffer_size, recv, "{toml}");
            assert_eq!(cfg.quic.udp_send_buffer_size, send, "{toml}");
        }
    }

    #[test]
    fn parse_observability_section() {
        let cfg = parse_with_listener(
            r#"
[observability]
listen_addr = "127.0.0.1:9090"
"#,
        );
        assert_eq!(
            cfg.observability.listen_addr,
            Some("127.0.0.1:9090".parse().unwrap())
        );
    }

    #[test]
    fn parse_listener_auth_and_redact_hash_in_debug_output() {
        let toml = r#"
[[listeners]]
listen_addr = "127.0.0.1:8443"

[listeners.auth]
enabled = true
username = "alice"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"
"#;
        let cfg = parse_toml(toml).unwrap();
        let auth = &cfg.listeners[0].auth;
        assert!(auth.enabled);
        assert_eq!(auth.username, "alice");
        assert!(auth.password_hash.starts_with("$argon2id$"));

        let debug = format!("{cfg:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("$argon2id$"));
    }

    #[test]
    fn parse_multiple_basic_users_and_redact_every_hash() {
        let toml = r#"
[[listeners]]
listen_addr = "127.0.0.1:8443"

[listeners.auth]
enabled = true
mode = "basic"

[[listeners.auth.users]]
username = "alice"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$YWxpY2U$aGFzaDE"

[[listeners.auth.users]]
username = "bob"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$Ym9i$aGFzaDI"
"#;
        let cfg = parse_toml(toml).unwrap();
        let auth = &cfg.listeners[0].auth;
        assert!(auth.username.is_empty());
        assert!(auth.password_hash.is_empty());
        assert_eq!(auth.users.len(), 2);
        assert_eq!(auth.users[0].username, "alice");
        assert_eq!(auth.users[1].username, "bob");

        let debug = format!("{cfg:?}");
        assert_eq!(debug.matches("[REDACTED]").count(), 2);
        assert!(!debug.contains("$argon2id$"));
    }

    #[test]
    fn parse_client_cert_auth_mode_with_roster() {
        let toml = r#"
[[listeners]]
listen_addr = "127.0.0.1:8443"

[listeners.auth]
enabled = true
mode = "client_cert"

[[clients]]
name = "laptop"
public_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdGVzdA=="
ipv4 = "10.89.0.2"
ipv6 = "fd00:abcd::2"

[[clients]]
name = "phone"
public_key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb3RoZXI="
"#;
        let cfg = parse_toml(toml).unwrap();
        let auth = &cfg.listeners[0].auth;
        assert_eq!(auth.mode, AuthMode::ClientCert);
        assert!(auth.client_cert_enabled());
        // The Basic pipeline must stand down, or a client certificate would not
        // be enough on its own.
        assert!(!auth.basic_enabled());

        assert_eq!(cfg.clients.len(), 2);
        assert_eq!(cfg.clients[0].name, "laptop");
        assert_eq!(cfg.clients[0].ipv4.as_deref(), Some("10.89.0.2"));
        assert_eq!(cfg.clients[0].ipv6.as_deref(), Some("fd00:abcd::2"));
        // A roster entry without fixed addresses falls back to the pool.
        assert_eq!(cfg.clients[1].ipv4, None);
        assert_eq!(cfg.clients[1].ipv6, None);
    }

    #[test]
    fn disabling_auth_overrides_the_mode() {
        let cfg = parse_toml(
            "[[listeners]]\nlisten_addr = \"127.0.0.1:8443\"\n\
             [listeners.auth]\nenabled = false\nmode = \"client_cert\"\n",
        )
        .unwrap();
        assert!(!cfg.listeners[0].auth.client_cert_enabled());
        assert!(!cfg.listeners[0].auth.basic_enabled());
    }

    #[test]
    fn parse_unknown_auth_mode_is_rejected() {
        // A typo here would otherwise silently fall back to Basic and lock out
        // every client certificate.
        assert!(
            parse_toml(
                "[[listeners]]\nlisten_addr = \"127.0.0.1:8443\"\n\
                 [listeners.auth]\nmode = \"mtls\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn listeners_are_explicit_and_can_use_different_authentication_modes() {
        let cfg = parse_toml(
            r#"
[[listeners]]
listen_addr = "0.0.0.0:8443"

[listeners.auth]
enabled = true
mode = "basic"
username = "alice"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"

[[listeners]]
listen_addr = "0.0.0.0:4443"
shards = 2

[listeners.auth]
mode = "client_cert"
"#,
        )
        .unwrap();

        assert_eq!(cfg.listeners.len(), 2);
        assert_eq!(cfg.listeners[0].shards, 1, "shards default to one");
        assert!(cfg.listeners[0].auth.basic_enabled());
        assert_eq!(cfg.listeners[0].auth.username, "alice");
        assert_eq!(cfg.listeners[1].shards, 2);
        assert!(cfg.listeners[1].auth.client_cert_enabled());
        assert!(!cfg.listeners[1].auth.basic_enabled());
    }

    #[test]
    fn http3_listener_can_override_the_global_datagram_size() {
        let cfg = parse_toml(
            r#"
[quic]
max_datagram_size = 1350

[[listeners]]
listen_addr = "0.0.0.0:8443"
max_datagram_size = 1200

[listeners.auth]
enabled = false

[[listeners]]
listen_addr = "0.0.0.0:8444"

[listeners.auth]
enabled = false
"#,
        )
        .unwrap();

        assert_eq!(cfg.quic.max_datagram_size, 1350);
        assert_eq!(cfg.listeners[0].max_datagram_size, Some(1200));
        assert_eq!(cfg.listeners[1].max_datagram_size, None);
    }

    #[test]
    fn parses_http2_listener_and_tuning() {
        let cfg = parse_toml(
            r#"
[http2]
initial_stream_window = 2097152
initial_connection_window = 33554432
max_concurrent_streams = 64
max_header_list_size = 4096
max_send_buffer_size = 131072
data_frame_budget = 524288
max_datagram_size = 4096

[[listeners]]
listen_addr = "127.0.0.1:8443"
transport = "http2"

[listeners.auth]
enabled = false
"#,
        )
        .unwrap();

        assert_eq!(cfg.listeners[0].transport, ListenerTransport::Http2);
        assert_eq!(cfg.listeners[0].shards, 1);
        assert_eq!(cfg.http2.initial_stream_window, 2 * 1024 * 1024);
        assert_eq!(cfg.http2.initial_connection_window, 32 * 1024 * 1024);
        assert_eq!(cfg.http2.max_concurrent_streams, 64);
        assert_eq!(cfg.http2.max_header_list_size, 4096);
        assert_eq!(cfg.http2.max_send_buffer_size, 128 * 1024);
        assert_eq!(cfg.http2.data_frame_budget, 512 * 1024);
        assert_eq!(cfg.http2.max_datagram_size, 4096);
    }

    #[test]
    fn a_listener_requires_an_address_and_authentication() {
        assert!(
            parse_toml("[[listeners]]\nshards = 2\n[listeners.auth]\nenabled = false\n").is_err()
        );
        assert!(parse_toml("[[listeners]]\nlisten_addr = \"127.0.0.1:443\"\n").is_err());
    }

    #[test]
    fn legacy_single_listener_fields_are_rejected() {
        let top_level_auth = format!("[auth]\nenabled = false\n{DISABLED_LISTENER}");
        assert!(parse_toml(&top_level_auth).is_err());

        let server_listener =
            format!("[server]\nlisten_addr = \"127.0.0.1:443\"\nshards = 1\n{DISABLED_LISTENER}");
        assert!(parse_toml(&server_listener).is_err());
    }

    #[test]
    fn parse_custom_connect_protocols() {
        let cfg = parse_with_listener(
            r#"
[ip_proxy]
connect_protocols = ["connect-ip"]
"#,
        );
        assert_eq!(cfg.ip_proxy.connect_protocols, vec!["connect-ip"]);
    }

    #[test]
    fn parse_quic_section() {
        let cfg = parse_with_listener(
            r#"
[quic]
max_datagram_size = 1200
initial_max_streams_bidi = 64
enable_dgram = false
enable_udp_gso = true
enable_udp_gro = false
enable_io_uring = false
"#,
        );
        assert_eq!(cfg.quic.max_datagram_size, 1200);
        assert_eq!(cfg.quic.initial_max_streams_bidi, 64);
        assert!(!cfg.quic.enable_dgram);
        assert!(cfg.quic.enable_udp_gso);
        assert!(!cfg.quic.enable_udp_gro);
        assert!(!cfg.quic.enable_io_uring);
        // Tuning knobs absent from the file keep their defaults.
        assert_eq!(cfg.quic.cc_algorithm, "bbr2");
        assert_eq!(cfg.quic.dgram_send_queue_len, 2048);
    }

    #[test]
    fn congestion_controller_defaults_and_explicit_legacy_override() {
        let omitted = parse_with_listener("");
        assert_eq!(omitted.quic.cc_algorithm, "bbr2");

        let partial = parse_with_listener("[quic]\nenable_udp_gso = true\n");
        assert_eq!(partial.quic.cc_algorithm, "bbr2");

        let legacy = parse_with_listener("[quic]\ncc_algorithm = \"cubic\"\n");
        assert_eq!(legacy.quic.cc_algorithm, "cubic");
    }

    #[test]
    fn parse_quic_tuning_knobs() {
        let cfg = parse_with_listener(
            r#"
[quic]
cc_algorithm = "bbr2"
max_pacing_rate_mbps = 1000
initial_congestion_window_packets = 10
initial_max_data = 1000000
initial_max_stream_data = 500000
max_connection_window = 2000000
max_stream_window = 1000000
dgram_recv_queue_len = 512
dgram_send_queue_len = 256
discover_pmtu = true
pmtud_max_probes = 5
"#,
        );
        assert_eq!(cfg.quic.cc_algorithm, "bbr2");
        assert_eq!(
            cfg.quic.max_pacing_rate_mbps,
            std::num::NonZeroU64::new(1000)
        );
        assert_eq!(cfg.quic.initial_congestion_window_packets, 10);

        let zero_rate = format!("[quic]\nmax_pacing_rate_mbps = 0\n{DISABLED_LISTENER}");
        assert!(parse_toml(&zero_rate).is_err());
        assert_eq!(cfg.quic.initial_max_data, 1_000_000);
        assert_eq!(cfg.quic.initial_max_stream_data, 500_000);
        assert_eq!(cfg.quic.max_connection_window, 2_000_000);
        assert_eq!(cfg.quic.max_stream_window, 1_000_000);
        assert_eq!(cfg.quic.dgram_recv_queue_len, 512);
        assert_eq!(cfg.quic.dgram_send_queue_len, 256);
        assert!(cfg.quic.discover_pmtu);
        assert_eq!(cfg.quic.pmtud_max_probes, 5);
        // Untouched fields still come from the defaults.
        assert_eq!(cfg.quic.max_datagram_size, 1350);
    }

    #[test]
    fn parse_udp_proxy_section() {
        let cfg = parse_with_listener(
            r#"
[udp_proxy]
enabled = false
connect_timeout_secs = 7
allow_targets = ["192.168.0.0/16"]
deny_targets = []
enable_udp_gso = true
"#,
        );
        assert!(!cfg.udp_proxy.enabled);
        assert_eq!(cfg.udp_proxy.connect_timeout_secs, 7);
        assert_eq!(cfg.udp_proxy.allow_targets, vec!["192.168.0.0/16"]);
        assert!(cfg.udp_proxy.deny_targets.is_empty());
        assert!(cfg.udp_proxy.enable_udp_gso);
    }

    #[test]
    fn parse_tcp_proxy_section() {
        let cfg = parse_with_listener(
            r#"
[tcp_proxy]
enabled = false
connect_timeout_secs = 3
allow_targets = ["192.168.0.0/16"]
deny_targets = []
"#,
        );
        assert!(!cfg.tcp_proxy.enabled);
        assert_eq!(cfg.tcp_proxy.connect_timeout_secs, 3);
        assert_eq!(cfg.tcp_proxy.allow_targets, vec!["192.168.0.0/16"]);
        assert!(cfg.tcp_proxy.deny_targets.is_empty());
    }

    #[test]
    fn parse_ip_proxy_section() {
        let cfg = parse_with_listener(
            r#"
[ip_proxy]
enabled = false
require_tun = true
tun_name = "tun7"
tun_mtu = 1400
ipv4_pool = "172.16.0.0/12"
ipv6_pool = "fd01::/64"
"#,
        );
        assert!(!cfg.ip_proxy.enabled);
        assert!(cfg.ip_proxy.require_tun);
        assert_eq!(cfg.ip_proxy.tun_name, "tun7");
        assert_eq!(cfg.ip_proxy.tun_mtu, 1400);
        assert_eq!(cfg.ip_proxy.ipv4_pool, "172.16.0.0/12");
    }

    #[test]
    fn parse_full_config() {
        let toml = r#"
[server]
idle_timeout_secs = 60
max_connections = 10000
max_connections_per_ip = 64
max_pending_auth_per_ip = 8
max_tunnels_per_connection = 100

[tls]
cert_path = "certs/server.crt"
key_path = "certs/server.key"

[quic]
max_datagram_size = 1350
initial_max_streams_bidi = 128
enable_dgram = true
cc_algorithm = "bbr2"
initial_congestion_window_packets = 32
initial_max_data = 16777216
initial_max_stream_data = 4194304
max_connection_window = 25165824
max_stream_window = 16777216
dgram_recv_queue_len = 2048
dgram_send_queue_len = 2048
discover_pmtu = false
retry_mode = "adaptive"
retry_connection_threshold = 64
retry_token_ttl_secs = 30

[tcp_proxy]
enabled = true
connect_timeout_secs = 10
allow_targets = ["0.0.0.0/0", "::/0"]
deny_targets = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

[udp_proxy]
enabled = true
uri_template = "/.well-known/masque/udp/{target_host}/{target_port}/"
allow_targets = ["0.0.0.0/0"]
deny_targets = ["127.0.0.0/8", "10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]

[ip_proxy]
enabled = true
uri_template = "/.well-known/masque/ip/{target}/{ipproto}/"
connect_protocols = ["connect-ip", "cf-connect-ip"]
tun_name = "masque0"
tun_mtu = 1280
ipv4_pool = "10.89.0.0/16"
ipv6_pool = "fd00:abcd::/64"

[[listeners]]
listen_addr = "0.0.0.0:443"
shards = 1

[listeners.auth]
enabled = true
mode = "basic"
username = ""
password_hash = ""
"#;
        let cfg = parse_toml(toml).unwrap();
        assert_eq!(cfg, ServerConfig::default());
    }

    #[test]
    fn parse_invalid_listen_addr() {
        let toml = r#"
[[listeners]]
listen_addr = "not-an-address"

[listeners.auth]
enabled = false
"#;
        assert!(parse_toml(toml).is_err());
    }

    #[test]
    fn parse_invalid_type() {
        let toml = format!(
            r#"
[server]
idle_timeout_secs = "not a number"
{DISABLED_LISTENER}
"#
        );
        assert!(parse_toml(&toml).is_err());
    }

    #[test]
    fn parse_unknown_field_is_rejected() {
        let toml = format!(
            r#"
[server]
unknown_field = 42
{DISABLED_LISTENER}
"#
        );
        assert!(parse_toml(&toml).is_err());
    }
}

#[cfg(test)]
mod target_defaults_tests {
    use super::*;
    use crate::policy::TargetPolicy;

    const LISTENER: &str =
        "[[listeners]]\nlisten_addr = '127.0.0.1:8449'\n[listeners.auth]\nenabled = false\n";

    #[test]
    fn omitted_udp_and_ip_policies_reject_private_destinations() {
        for suffix in [
            "",
            "[udp_proxy]\nenabled = true\n[ip_proxy]\nenabled = true\n",
        ] {
            let config = parse_toml(&format!("{LISTENER}{suffix}")).unwrap();
            let udp = TargetPolicy::new(
                &config.udp_proxy.allow_targets,
                &config.udp_proxy.deny_targets,
            )
            .unwrap();
            let ip = TargetPolicy::new(
                &config.ip_proxy.allow_targets,
                &config.ip_proxy.deny_targets,
            )
            .unwrap();
            assert_eq!(config.udp_proxy.deny_targets, config.tcp_proxy.deny_targets);
            assert_eq!(config.ip_proxy.deny_targets, config.tcp_proxy.deny_targets);
            for address in [
                "127.0.0.1",
                "10.1.2.3",
                "169.254.1.1",
                "172.16.0.1",
                "192.168.1.1",
                "::ffff:192.168.1.1",
                "::1",
                "fc00::1",
                "fe80::1",
            ] {
                assert!(!udp.is_allowed(address.parse().unwrap()), "{address}");
                assert!(!ip.is_allowed(address.parse().unwrap()), "{address}");
            }
            assert!(udp.is_allowed("192.0.2.1".parse().unwrap()));
            // Preserve UDP's existing IPv4-only allow default.
            assert!(!udp.is_allowed("2001:db8::1".parse().unwrap()));
            assert!(ip.is_allowed("2001:db8::1".parse().unwrap()));
        }
    }

    #[test]
    fn explicit_private_policy_is_independent_and_preserved() {
        let config = parse_toml(&format!(
            "{LISTENER}[ip_proxy]\nallow_targets = ['10.20.0.0/16']\ndeny_targets = []\n"
        ))
        .unwrap();
        let ip = TargetPolicy::new(
            &config.ip_proxy.allow_targets,
            &config.ip_proxy.deny_targets,
        )
        .unwrap();
        let udp = TargetPolicy::new(
            &config.udp_proxy.allow_targets,
            &config.udp_proxy.deny_targets,
        )
        .unwrap();
        assert!(ip.is_allowed("10.20.0.1".parse().unwrap()));
        assert!(!ip.is_allowed("10.21.0.1".parse().unwrap()));
        assert!(!ip.is_allowed("192.0.2.1".parse().unwrap()));
        assert!(!udp.is_allowed("10.20.0.1".parse().unwrap()));
        let explicit = parse_toml(&format!("{LISTENER}[udp_proxy]\ndeny_targets = []\n")).unwrap();
        assert!(explicit.udp_proxy.deny_targets.is_empty());
    }

    #[test]
    fn dns_section_defaults_and_upstream_uri_parsing() {
        let omitted = parse_toml(LISTENER).unwrap();
        assert_eq!(omitted.dns, DnsSection::default());
        assert_eq!(omitted.dns.mode, DnsMode::Async);
        assert_eq!(omitted.dns.ip_strategy, DnsIpStrategy::Ipv6First);
        assert_eq!(omitted.dns.query_timeout_secs, 3);
        assert_eq!(omitted.dns.max_concurrent_lookups, 128);
        assert!(omitted.dns.use_hosts_file);
        assert!(omitted.dns.upstreams.is_empty());

        let bare_v4 = parse_dns_upstream("1.1.1.1").unwrap();
        assert_eq!(bare_v4.protocol, DnsProtocol::Udp);
        assert_eq!(bare_v4.address, "1.1.1.1:53".parse().unwrap());
        assert_eq!(bare_v4.server_name, None);
        assert_eq!(bare_v4.path, None);

        let bare_v6 = parse_dns_upstream("[2001:db8::53]").unwrap();
        assert_eq!(bare_v6.protocol, DnsProtocol::Udp);
        assert_eq!(bare_v6.address, "[2001:db8::53]:53".parse().unwrap());

        let udp = parse_dns_upstream("udp://1.1.1.1:5353").unwrap();
        assert_eq!(udp.protocol, DnsProtocol::Udp);
        assert_eq!(udp.address, "1.1.1.1:5353".parse().unwrap());

        let tcp = parse_dns_upstream("tcp://[2001:db8::53]").unwrap();
        assert_eq!(tcp.protocol, DnsProtocol::Tcp);
        assert_eq!(tcp.address, "[2001:db8::53]:53".parse().unwrap());

        let dot = parse_dns_upstream("tls://1.1.1.1#Cloudflare-DNS.com").unwrap();
        assert_eq!(dot.protocol, DnsProtocol::Dot);
        assert_eq!(dot.address, "1.1.1.1:853".parse().unwrap());
        assert_eq!(dot.server_name.as_deref(), Some("cloudflare-dns.com"));

        let doh_default = parse_dns_upstream("https://1.1.1.1").unwrap();
        assert_eq!(doh_default.protocol, DnsProtocol::Doh);
        assert_eq!(doh_default.address, "1.1.1.1:443".parse().unwrap());
        assert_eq!(doh_default.path.as_deref(), Some("/dns-query"));

        let doh_custom = parse_dns_upstream("https://[2001:db8::1]:8443/custom#dns.test").unwrap();
        assert_eq!(doh_custom.protocol, DnsProtocol::Doh);
        assert_eq!(doh_custom.address, "[2001:db8::1]:8443".parse().unwrap());
        assert_eq!(doh_custom.path.as_deref(), Some("/custom"));
        assert_eq!(doh_custom.server_name.as_deref(), Some("dns.test"));

        let doq = parse_dns_upstream("quic://94.140.14.140:8853#dns.adguard.example").unwrap();
        assert_eq!(doq.protocol, DnsProtocol::Doq);
        assert_eq!(doq.address, "94.140.14.140:8853".parse().unwrap());
        assert_eq!(doq.server_name.as_deref(), Some("dns.adguard.example"));

        for invalid in [
            "",
            " 1.1.1.1",
            "https://dns.example.test/dns-query",
            "1.1.1.1:0",
            "0.0.0.0:53",
            "udp://[::]:53",
            "udp://1.1.1.1/path",
            "tls://1.1.1.1/dns-query",
            "udp://1.1.1.1#dns.test",
            "tcp://1.1.1.1#dns.test",
            "ftp://1.1.1.1",
            "https://1.1.1.1/dns-query?dns=abc",
            "tls://1.1.1.1#",
        ] {
            assert!(
                parse_dns_upstream(invalid).is_err(),
                "expected error for {invalid:?}"
            );
        }
    }

    #[test]
    fn account_governance_fields_omit_defaults_when_serialized_and_round_trip() {
        let minimal_user = BasicUser {
            username: "alice".into(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$hash".into(),
            ..BasicUser::default()
        };
        let encoded_minimal_user = toml::to_string(&minimal_user).unwrap();
        assert!(!encoded_minimal_user.contains("account_id"));
        assert!(!encoded_minimal_user.contains("enabled"));
        assert!(!encoded_minimal_user.contains("max_tunnels"));
        assert!(!encoded_minimal_user.contains("tcp_targets"));

        let restricted_user = BasicUser {
            username: "bob".into(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$hash".into(),
            account_id: Some("shared-ops".into()),
            enabled: false,
            allow_tcp: Some(true),
            allow_udp: Some(false),
            allow_ip: Some(false),
            max_tunnels: Some(4),
            tcp_targets: Some(TargetRestrictionSection {
                allow_targets: Some(vec!["192.0.2.0/24".into()]),
                deny_targets: vec!["192.0.2.9/32".into()],
                allow_ports: Some(vec![443]),
            }),
            udp_targets: None,
            ip_targets: Some(IpTargetRestrictionSection {
                allow_targets: Some(vec!["198.51.100.0/24".into()]),
                deny_targets: Vec::new(),
            }),
        };
        let encoded_restricted_user = toml::to_string(&restricted_user).unwrap();
        let decoded_restricted_user: BasicUser = toml::from_str(&encoded_restricted_user).unwrap();
        assert_eq!(decoded_restricted_user, restricted_user);

        let minimal_client = ClientEntry {
            name: "laptop".into(),
            public_key: "key".into(),
            ..ClientEntry::default()
        };
        let encoded_minimal_client = toml::to_string(&minimal_client).unwrap();
        assert!(!encoded_minimal_client.contains("enabled"));
        assert!(!encoded_minimal_client.contains("max_tunnels"));

        let restricted_client = ClientEntry {
            name: "quarantined".into(),
            public_key: "key".into(),
            ipv4: Some("10.89.0.2".into()),
            ipv6: None,
            enabled: false,
            allow_tcp: Some(false),
            allow_udp: Some(true),
            allow_ip: Some(true),
            max_tunnels: Some(2),
            tcp_targets: None,
            udp_targets: Some(TargetRestrictionSection {
                allow_targets: None,
                deny_targets: vec!["127.0.0.1/32".into()],
                allow_ports: Some(vec![8443]),
            }),
            ip_targets: Some(IpTargetRestrictionSection {
                allow_targets: Some(vec!["203.0.113.0/24".into()]),
                deny_targets: Vec::new(),
            }),
        };
        let encoded_restricted_client = toml::to_string(&restricted_client).unwrap();
        let decoded_restricted_client: ClientEntry =
            toml::from_str(&encoded_restricted_client).unwrap();
        assert_eq!(decoded_restricted_client, restricted_client);
    }
}
