//! Shareable, credential-free diagnostics for support requests.
//!
//! The bundle is assembled from typed configuration fields. It never copies
//! the source TOML, logs, environment variables, usernames, password hashes,
//! client labels, or public/private key material, which makes accidental
//! disclosure much harder than trying to redact arbitrary text afterwards.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use boring::x509::X509;
use serde::Serialize;

use masque::config::{ListenerTransport, ResolvedListener, ServerConfig};

use super::host;

#[derive(Debug, Serialize)]
pub struct SupportBundle {
    schema_version: u8,
    generated_at_unix_seconds: u64,
    application: ApplicationSummary,
    host: HostSummary,
    configuration: ConfigurationSummary,
    tls: TlsSummary,
    connect_ip_diagnostics: Vec<DiagnosticSummary>,
    systemd: SystemdSummary,
    privacy: PrivacySummary,
}

#[derive(Debug, Serialize)]
struct ApplicationSummary {
    name: &'static str,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct HostSummary {
    os: &'static str,
    architecture: &'static str,
    kernel_release: Option<String>,
    logical_cpus: Option<usize>,
}

/// Only aggregate values from the on-disk configuration. No identities,
/// address literals, credentials or upstream URLs enter this record.
#[derive(Debug, Serialize)]
pub(crate) struct FeatureSummary {
    dns_mode: &'static str,
    ip_strategy: &'static str,
    custom_upstreams: usize,
    disabled_entries: usize,
    quota_entries: usize,
    restricted_entries: usize,
    udp_bind: bool,
    bind_max_contexts: usize,
    discover_pmtu: bool,
    pmtud_max_probes: u8,
    tun_mtu: usize,
    h3_ipv6_mtu_risk: bool,
}

pub(crate) fn features(config: &masque::config::ServerConfig) -> FeatureSummary {
    let basic = config
        .listeners
        .iter()
        .filter(|l| l.auth.basic_enabled())
        .flat_map(|l| &l.auth.users);
    let mut counts = [0usize; 3];
    for (disabled, quota, restricted) in basic
        .map(|u| {
            (
                !u.enabled,
                u.max_tunnels.is_some(),
                u.allow_tcp == Some(false)
                    || u.allow_udp == Some(false)
                    || u.allow_ip == Some(false)
                    || u.tcp_targets.is_some()
                    || u.udp_targets.is_some()
                    || u.ip_targets.is_some(),
            )
        })
        .chain(config.clients.iter().map(|c| {
            (
                !c.enabled,
                c.max_tunnels.is_some(),
                c.allow_tcp == Some(false)
                    || c.allow_udp == Some(false)
                    || c.allow_ip == Some(false)
                    || c.tcp_targets.is_some()
                    || c.udp_targets.is_some()
                    || c.ip_targets.is_some(),
            )
        }))
    {
        counts[0] += usize::from(disabled);
        counts[1] += usize::from(quota);
        counts[2] += usize::from(restricted);
    }
    FeatureSummary {
        dns_mode: config.dns.mode.label(),
        ip_strategy: config.dns.ip_strategy.label(),
        custom_upstreams: config.dns.upstreams.len(),
        disabled_entries: counts[0],
        quota_entries: counts[1],
        restricted_entries: counts[2],
        udp_bind: config.udp_proxy.enabled && config.udp_proxy.enable_bind,
        bind_max_contexts: config.udp_proxy.bind_max_contexts,
        discover_pmtu: config.quic.discover_pmtu,
        pmtud_max_probes: config.quic.pmtud_max_probes,
        tun_mtu: config.ip_proxy.tun_mtu,
        // 1350 is the recommended outer ceiling, not a measured path MTU.
        h3_ipv6_mtu_risk: config.ip_proxy.enabled
            && !config.ip_proxy.ipv6_pool.is_empty()
            && config.quic.enable_dgram
            && config.listeners.iter().any(|l| {
                l.transport == masque::config::ListenerTransport::Http3
                    && l.max_datagram_size.unwrap_or(config.quic.max_datagram_size) < 1350
            }),
    }
}

#[derive(Debug, Serialize)]
struct ConfigurationSummary {
    valid: bool,
    config_file: FileSummary,
    listeners: Vec<ListenerSummary>,
    registered_client_count: usize,
    features: FeatureSummary,
    server: ServerLimitsSummary,
    protocols: ProtocolSummary,
    quic: QuicSummary,
    http2: Http2Summary,
    dns: DnsSummary,
    observability_listen_addr: Option<String>,
}

#[derive(Debug, Serialize)]
struct FileSummary {
    exists: bool,
    regular_file: bool,
    size_bytes: Option<u64>,
    #[cfg(unix)]
    mode: Option<String>,
    #[cfg(unix)]
    group_or_other_writable: Option<bool>,
}

#[derive(Debug, Serialize)]
struct ListenerSummary {
    listen_addr: String,
    transport: &'static str,
    shards: usize,
    max_datagram_size: Option<usize>,
    authentication: &'static str,
    stealth: bool,
    basic_user_count: usize,
}

#[derive(Debug, Serialize)]
struct ServerLimitsSummary {
    idle_timeout_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http2_connection_idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tcp_tunnel_idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_tunnel_idle_timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_tunnel_idle_timeout_secs: Option<u64>,
    max_connections: usize,
    max_connections_per_ip: usize,
    max_pending_auth_per_ip: usize,
    max_tunnels_per_connection: usize,
}

#[derive(Debug, Serialize)]
struct ProtocolSummary {
    connect_tcp_enabled: bool,
    connect_udp_enabled: bool,
    connect_ip_enabled: bool,
    tcp_connect_timeout_secs: u64,
    udp_connect_timeout_secs: u64,
    tcp_allow_rule_count: usize,
    tcp_deny_rule_count: usize,
    udp_allow_rule_count: usize,
    udp_deny_rule_count: usize,
    tun_name: Option<String>,
    tun_mtu: Option<usize>,
    tun_offload: Option<bool>,
}

#[derive(Debug, Serialize)]
struct QuicSummary {
    max_datagram_size: usize,
    congestion_controller: String,
    udp_gso: bool,
    udp_gro: bool,
    path_mtu_discovery: bool,
    pmtud_max_probes: u8,
    datagram_receive_queue: usize,
    datagram_send_queue: usize,
}

#[derive(Debug, Serialize)]
struct Http2Summary {
    initial_stream_window: u32,
    initial_connection_window: u32,
    max_concurrent_streams: u32,
    max_datagram_size: usize,
}

#[derive(Debug, Serialize)]
struct DnsSummary {
    mode: &'static str,
    ip_strategy: &'static str,
    query_timeout_secs: u64,
    max_concurrent_lookups: usize,
    use_hosts_file: bool,
    cache_max_entries: usize,
    cache_max_ttl_secs: u64,
    cache_negative_ttl_secs: u64,
    upstream_count: usize,
    upstream_protocols: Vec<&'static str>,
    custom_ca_configured: bool,
}

#[derive(Debug, Serialize)]
struct TlsSummary {
    certificate_file: FileSummary,
    private_key_file: FileSummary,
    certificate_not_before: Option<String>,
    certificate_not_after: Option<String>,
}

#[derive(Debug, Serialize)]
struct DiagnosticSummary {
    level: &'static str,
    name: &'static str,
}

#[derive(Debug, Default, Serialize)]
struct SystemdSummary {
    available: bool,
    load_state: Option<String>,
    active_state: Option<String>,
    sub_state: Option<String>,
    unit_file_state: Option<String>,
}

#[derive(Debug, Serialize)]
struct PrivacySummary {
    excluded: [&'static str; 8],
}

/// Collect a support report from already parsed and validated configuration.
pub fn collect(
    config_path: &Path,
    config: &ServerConfig,
    listeners: &[ResolvedListener],
) -> SupportBundle {
    let generated_at_unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let certificate = read_certificate_window(&config.tls.cert_path);
    let connect_ip_diagnostics = host::diagnose_connect_ip(&config.ip_proxy)
        .checks()
        .iter()
        .map(|check| DiagnosticSummary {
            level: check.level.label(),
            name: check.name,
        })
        .collect();

    SupportBundle {
        schema_version: 1,
        generated_at_unix_seconds,
        application: ApplicationSummary {
            name: "masque-server",
            version: env!("CARGO_PKG_VERSION"),
        },
        host: HostSummary {
            os: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
            kernel_release: command_line("uname", &["-r"]),
            logical_cpus: std::thread::available_parallelism().ok().map(usize::from),
        },
        configuration: ConfigurationSummary {
            valid: true,
            config_file: file_summary(config_path),
            listeners: listeners
                .iter()
                .map(|listener| ListenerSummary {
                    listen_addr: listener.listen_addr.to_string(),
                    transport: listener.transport.as_str(),
                    shards: listener.shards,
                    max_datagram_size: (listener.transport == ListenerTransport::Http3).then(
                        || listener.effective_quic_max_datagram_size(config.quic.max_datagram_size),
                    ),
                    authentication: listener.auth.label(),
                    stealth: listener.auth.stealth_enabled(),
                    basic_user_count: basic_user_count(&listener.auth),
                })
                .collect(),
            registered_client_count: config.clients.len(),
            features: features(config),
            server: ServerLimitsSummary {
                idle_timeout_secs: config.server.idle_timeout_secs,
                quic_idle_timeout_secs: config.server.quic_idle_timeout_secs,
                http2_connection_idle_timeout_secs: config
                    .server
                    .http2_connection_idle_timeout_secs,
                tcp_tunnel_idle_timeout_secs: config.server.tcp_tunnel_idle_timeout_secs,
                udp_tunnel_idle_timeout_secs: config.server.udp_tunnel_idle_timeout_secs,
                ip_tunnel_idle_timeout_secs: config.server.ip_tunnel_idle_timeout_secs,
                max_connections: config.server.max_connections,
                max_connections_per_ip: config.server.max_connections_per_ip,
                max_pending_auth_per_ip: config.server.max_pending_auth_per_ip,
                max_tunnels_per_connection: config.server.max_tunnels_per_connection,
            },
            protocols: ProtocolSummary {
                connect_tcp_enabled: config.tcp_proxy.enabled,
                connect_udp_enabled: config.udp_proxy.enabled,
                connect_ip_enabled: config.ip_proxy.enabled,
                tcp_connect_timeout_secs: config.tcp_proxy.connect_timeout_secs,
                udp_connect_timeout_secs: config.udp_proxy.connect_timeout_secs,
                tcp_allow_rule_count: config.tcp_proxy.allow_targets.len(),
                tcp_deny_rule_count: config.tcp_proxy.deny_targets.len(),
                udp_allow_rule_count: config.udp_proxy.allow_targets.len(),
                udp_deny_rule_count: config.udp_proxy.deny_targets.len(),
                tun_name: config
                    .ip_proxy
                    .enabled
                    .then(|| config.ip_proxy.tun_name.clone()),
                tun_mtu: config.ip_proxy.enabled.then_some(config.ip_proxy.tun_mtu),
                tun_offload: config
                    .ip_proxy
                    .enabled
                    .then_some(config.ip_proxy.tun_offload),
            },
            quic: QuicSummary {
                max_datagram_size: config.quic.max_datagram_size,
                congestion_controller: config.quic.cc_algorithm.clone(),
                udp_gso: config.quic.enable_udp_gso,
                udp_gro: config.quic.enable_udp_gro,
                path_mtu_discovery: config.quic.discover_pmtu,
                pmtud_max_probes: config.quic.pmtud_max_probes,
                datagram_receive_queue: config.quic.dgram_recv_queue_len,
                datagram_send_queue: config.quic.dgram_send_queue_len,
            },
            http2: Http2Summary {
                initial_stream_window: config.http2.initial_stream_window,
                initial_connection_window: config.http2.initial_connection_window,
                max_concurrent_streams: config.http2.max_concurrent_streams,
                max_datagram_size: config.http2.max_datagram_size,
            },
            dns: DnsSummary {
                mode: config.dns.mode.label(),
                ip_strategy: config.dns.ip_strategy.label(),
                query_timeout_secs: config.dns.query_timeout_secs,
                max_concurrent_lookups: config.dns.max_concurrent_lookups,
                use_hosts_file: config.dns.use_hosts_file,
                cache_max_entries: config.dns.cache_max_entries,
                cache_max_ttl_secs: config.dns.cache_max_ttl_secs,
                cache_negative_ttl_secs: config.dns.cache_negative_ttl_secs,
                upstream_count: config.dns.upstreams.len(),
                upstream_protocols: config
                    .dns
                    .upstreams
                    .iter()
                    .filter_map(|raw| masque::config::parse_dns_upstream(raw).ok())
                    .map(|upstream| upstream.protocol.label())
                    .collect(),
                custom_ca_configured: config.dns.ca_cert_path.is_some(),
            },
            observability_listen_addr: config
                .observability
                .listen_addr
                .map(|address| address.to_string()),
        },
        tls: TlsSummary {
            certificate_file: file_summary(&config.tls.cert_path),
            private_key_file: file_summary(&config.tls.key_path),
            certificate_not_before: certificate
                .as_ref()
                .map(|cert| cert.not_before().to_string()),
            certificate_not_after: certificate
                .as_ref()
                .map(|cert| cert.not_after().to_string()),
        },
        connect_ip_diagnostics,
        systemd: systemd_summary(),
        privacy: PrivacySummary {
            excluded: [
                "raw configuration",
                "usernames and password hashes",
                "client names and assigned addresses",
                "certificate subjects and serial numbers",
                "public and private key material",
                "environment variables",
                "logs",
                "traffic destinations and counters",
            ],
        },
    }
}

/// Serialize a support report using a stable, human-readable JSON layout.
pub fn to_json(bundle: &SupportBundle) -> anyhow::Result<String> {
    let mut json =
        serde_json::to_string_pretty(bundle).context("failed to serialize support bundle")?;
    json.push('\n');
    Ok(json)
}

/// Create a private support report without replacing an existing path.
pub fn write(path: &Path, bundle: &SupportBundle) -> anyhow::Result<()> {
    let json = to_json(bundle)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "failed to create {} (refusing to overwrite an existing path)",
            path.display()
        )
    })?;
    file.write_all(json.as_bytes())
        .with_context(|| format!("failed to write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync {}", path.display()))
}

fn basic_user_count(auth: &masque::config::AuthSection) -> usize {
    if !auth.basic_enabled() {
        0
    } else if auth.users.is_empty() {
        usize::from(!auth.username.is_empty())
    } else {
        auth.users.len()
    }
}

/// Read-only local service overview. Journal evidence is scoped to the current
/// systemd invocation; an absent or inaccessible record is never called success.
pub async fn print_status(
    path: &Path,
    cert_override: Option<&Path>,
    key_override: Option<&Path>,
    status_socket: &Path,
) -> anyhow::Result<()> {
    println!("masque-server {}", env!("CARGO_PKG_VERSION"));
    let service = systemd_summary();
    println!(
        "systemd service: {} ({})",
        service.active_state.as_deref().unwrap_or("unavailable"),
        service.sub_state.as_deref().unwrap_or("unknown")
    );
    let reload = if service.active_state.as_deref() == Some("active") {
        last_reload_result()
    } else {
        None
    };
    println!(
        "last reload in current service invocation: {}",
        reload.unwrap_or("unknown (no accessible matching journal record)")
    );
    println!("reload evidence is historical; it does not prove later file changes were applied");

    let validated = (|| -> anyhow::Result<(ServerConfig, Vec<ResolvedListener>)> {
        let text = fs::read_to_string(path).context("cannot read configuration")?;
        let mut cfg = masque::config::parse_toml(&text).context("cannot parse configuration")?;
        if let Some(cert) = cert_override {
            cfg.tls.cert_path = cert.to_path_buf();
        }
        if let Some(key) = key_override {
            cfg.tls.key_path = key.to_path_buf();
        }
        if let Some(cert) = read_certificate_window(&cfg.tls.cert_path) {
            println!("certificate expires: {}", cert.not_after());
        } else {
            println!("certificate expiry: unavailable");
        }
        let listeners =
            masque::server::validate_config(&cfg).context("configuration validation failed")?;
        Ok((cfg, listeners))
    })();
    let (cfg, listeners) = match validated {
        Ok(pair) => pair,
        Err(error) => {
            println!("configuration: invalid or unavailable");
            return Err(error);
        }
    };
    println!("configuration: valid (on disk; may differ from the running process)");
    let comparison = masque::server::Server::compare_live_status(status_socket, path, &cfg).await;
    match comparison {
        Ok(sections) => {
            println!("loaded configuration: verified against a live process snapshot");
            for (section, state) in sections {
                println!("  {section}: {state}");
            }
        }
        Err(_) => println!(
            "loaded configuration: unknown (no accessible matching runtime snapshot; use the same config, TLS overrides and status socket)"
        ),
    }

    for listener in listeners {
        println!(
            "configured listener {} transport={} auth={}",
            listener.listen_addr,
            listener.transport.as_str(),
            listener.auth.label()
        );
    }
    Ok(())
}

fn last_reload_result() -> Option<&'static str> {
    let id = command_line(
        "systemctl",
        &[
            "show",
            "masque.service",
            "--property=InvocationID",
            "--value",
        ],
    )?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let filter = format!("_SYSTEMD_INVOCATION_ID={id}");
    let output = command_line(
        "journalctl",
        &["--no-pager", "-n", "500", "-o", "cat", &filter],
    )?;
    classify_reload(&output)
}

fn classify_reload(journal: &str) -> Option<&'static str> {
    journal.lines().rev().find_map(|line| {
        if line.contains("configuration reload failed, keeping the previous TLS identity and authentication state") {
            Some("failed; previous identity and authentication remain active")
        } else if line.contains("TLS identity and authentication state reloaded") || line.contains("TLS identity reloaded") {
            Some("succeeded")
        } else { None }
    })
}

fn read_certificate_window(path: &Path) -> Option<X509> {
    let pem = fs::read(path).ok()?;
    X509::stack_from_pem(&pem).ok()?.into_iter().next()
}

fn file_summary(path: &Path) -> FileSummary {
    let metadata = fs::metadata(path).ok();
    #[cfg(unix)]
    let mode = metadata.as_ref().map(|metadata| {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.permissions().mode() & 0o7777
    });
    FileSummary {
        exists: metadata.is_some(),
        regular_file: metadata.as_ref().is_some_and(std::fs::Metadata::is_file),
        size_bytes: metadata.as_ref().map(std::fs::Metadata::len),
        #[cfg(unix)]
        mode: mode.map(|mode| format!("{mode:04o}")),
        #[cfg(unix)]
        group_or_other_writable: mode.map(|mode| mode & 0o022 != 0),
    }
}

fn command_line(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn systemd_summary() -> SystemdSummary {
    let output = Command::new("systemctl")
        .args([
            "show",
            "masque.service",
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=SubState",
            "--property=UnitFileState",
        ])
        .output();
    let Ok(output) = output else {
        return SystemdSummary::default();
    };
    if !output.status.success() {
        return SystemdSummary::default();
    }
    let mut summary = SystemdSummary {
        available: true,
        ..SystemdSummary::default()
    };
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = (!value.is_empty()).then(|| value.to_owned());
        match key {
            "LoadState" => summary.load_state = value,
            "ActiveState" => summary.active_state = value,
            "SubState" => summary.sub_state = value,
            "UnitFileState" => summary.unit_file_state = value,
            _ => {}
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use masque::config::{AuthMode, BasicUser, ListenerTransport};

    #[test]
    fn serialized_bundle_never_contains_credentials_or_roster_identity() {
        let mut config = ServerConfig::default();
        config.ip_proxy.enabled = false;
        config.clients.push(masque::config::ClientEntry {
            name: "PRIVATE-CLIENT-LABEL".into(),
            public_key: "PRIVATE-PUBLIC-KEY".into(),
            ipv4: Some("10.89.0.99".into()),
            ipv6: None,
            ..Default::default()
        });
        config.listeners[0].auth.enabled = true;
        config.listeners[0].auth.mode = AuthMode::Basic;
        config.listeners[0].auth.username.clear();
        config.listeners[0].auth.password_hash.clear();
        config.listeners[0].auth.users = vec![BasicUser {
            username: "PRIVATE-USERNAME".into(),
            password_hash: "PRIVATE-PASSWORD-HASH".into(),
            ..BasicUser::default()
        }];
        let listeners = vec![ResolvedListener {
            listen_addr: config.listeners[0].listen_addr,
            transport: ListenerTransport::Http3,
            shards: 1,
            max_datagram_size: None,
            tcp_targets: None,
            udp_targets: None,
            auth: config.listeners[0].auth.clone(),
        }];

        let json = to_json(&collect(
            Path::new("/path/that/does/not/embed/the/config/name"),
            &config,
            &listeners,
        ))
        .unwrap();
        for secret in [
            "PRIVATE-CLIENT-LABEL",
            "PRIVATE-PUBLIC-KEY",
            "PRIVATE-USERNAME",
            "PRIVATE-PASSWORD-HASH",
            "10.89.0.99",
        ] {
            assert!(!json.contains(secret), "bundle leaked {secret}");
        }
        assert!(json.contains("\"basic_user_count\": 1"));
        assert!(json.contains("\"stealth\": true"));
        assert!(json.contains("\"registered_client_count\": 1"));
    }
}

#[cfg(test)]
mod status_tests {
    use super::classify_reload;
    #[test]
    fn last_reload_reports_latest_known_result() {
        assert_eq!(classify_reload("unrelated"), None);
        assert_eq!(
            classify_reload(
                "TLS identity reloaded\nconfiguration reload failed, keeping the previous TLS identity and authentication state"
            ),
            Some("failed; previous identity and authentication remain active")
        );
        assert_eq!(
            classify_reload(
                "configuration reload failed, keeping the previous TLS identity and authentication state\nTLS identity and authentication state reloaded"
            ),
            Some("succeeded")
        );
    }
}
