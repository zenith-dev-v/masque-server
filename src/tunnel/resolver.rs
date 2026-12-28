//! Bounded, cancel-safe target DNS resolver supporting async UDP/TCP/DoT/DoH/DoQ
//! as well as legacy system `getaddrinfo` resolution.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::{
    DnsIpStrategy, DnsMode, DnsProtocol, DnsSection, DnsUpstream, parse_dns_upstream,
};
use crate::dns::{RecordType, normalize_dns_name};

mod cache;
mod cache_core;
mod coalesce;
mod doq_slot;
mod doq_state;
mod strategy;
mod system_files;
mod transport;

use self::cache::{CacheValue, InFlightOutcome, SharedDnsCache};
use self::cache_core::{
    CacheFamilyOrder, CachedDualStackDecision, CachedFamilyState, resolve_cached_dual_stack,
};
use self::coalesce::LookupDecision;
use self::strategy::{
    DualStackDecision, DualStackFamily, ExchangeAttemptOutcome, FailoverExhausted, FailoverState,
    FailoverStep, IpFamilyOrder, LookupMode, LookupOutcome, PermitReleaseTiming,
    combine_dual_stack_decision, dedup_ips, permit_release_timing,
};
use self::system_files::{HostsTable, load_system_hosts, load_system_resolv_conf};
use self::transport::{ExchangeError, TlsClientContexts, UpstreamTransport};

/// Leave headroom in Tokio's blocking pool for credential checks and host I/O.
const MAX_LOOKUPS_PER_CONNECTION: usize = 8;

pub(crate) struct ResolverBudget {
    global: Arc<Semaphore>,
    engine: Arc<ResolverEngine>,
}

enum ResolverEngine {
    System {
        ip_strategy: DnsIpStrategy,
    },
    Async {
        ip_strategy: DnsIpStrategy,
        query_timeout: Duration,
        use_hosts_file: bool,
        hosts: HostsTable,
        search: Vec<String>,
        ndots: usize,
        custom_upstreams: bool,
        upstreams: Vec<UpstreamTransport>,
        cache: Option<Arc<SharedDnsCache>>,
    },
}

impl Default for ResolverBudget {
    fn default() -> Self {
        Self::from_config(&DnsSection::default())
            .expect("default DNS resolver configuration is valid")
    }
}

impl ResolverBudget {
    pub(crate) fn from_config(dns: &DnsSection) -> anyhow::Result<Self> {
        let global = Arc::new(Semaphore::new(dns.max_concurrent_lookups));
        let engine = match dns.mode {
            DnsMode::System => ResolverEngine::System {
                ip_strategy: dns.ip_strategy,
            },
            DnsMode::Async => {
                let hosts = if dns.use_hosts_file {
                    load_system_hosts()
                } else {
                    HostsTable::default()
                };

                let custom_upstreams = !dns.upstreams.is_empty();
                let (parsed_upstreams, search, ndots) = if custom_upstreams {
                    let mut parsed = Vec::with_capacity(dns.upstreams.len());
                    for entry in &dns.upstreams {
                        parsed.push(parse_dns_upstream(entry).map_err(anyhow::Error::msg)?);
                    }
                    (parsed, Vec::new(), 1usize)
                } else {
                    let resolv = load_system_resolv_conf();
                    let parsed = resolv
                        .nameservers
                        .into_iter()
                        .map(|address| DnsUpstream {
                            protocol: DnsProtocol::Udp,
                            address,
                            server_name: None,
                            path: None,
                        })
                        .collect();
                    (parsed, resolv.search, resolv.ndots)
                };

                let needs_tls = parsed_upstreams.iter().any(|upstream| {
                    matches!(upstream.protocol, DnsProtocol::Dot | DnsProtocol::Doh)
                });
                let tls = needs_tls
                    .then(|| TlsClientContexts::new(dns.ca_cert_path.as_deref()))
                    .transpose()?;
                let ca_cert_str = dns.ca_cert_path.as_deref().and_then(|path| path.to_str());
                let query_timeout = Duration::from_secs(dns.query_timeout_secs);

                let mut upstreams = Vec::with_capacity(parsed_upstreams.len());
                for upstream in &parsed_upstreams {
                    upstreams.push(UpstreamTransport::from_config(
                        upstream,
                        tls.as_ref(),
                        ca_cert_str,
                        query_timeout,
                    )?);
                }

                let cache = (dns.cache_max_entries > 0).then(|| {
                    let max_in_flight = dns.max_concurrent_lookups.saturating_mul(2).max(64);
                    Arc::new(SharedDnsCache::new(
                        dns.cache_max_entries,
                        dns.cache_max_ttl_secs,
                        dns.cache_negative_ttl_secs,
                        max_in_flight,
                    ))
                });

                ResolverEngine::Async {
                    ip_strategy: dns.ip_strategy,
                    query_timeout,
                    use_hosts_file: dns.use_hosts_file,
                    hosts,
                    search,
                    ndots,
                    custom_upstreams,
                    upstreams,
                    cache,
                }
            }
        };

        Ok(Self {
            global,
            engine: Arc::new(engine),
        })
    }

    pub(crate) fn connection(&self) -> TargetResolver {
        TargetResolver {
            global: Arc::clone(&self.global),
            local: Arc::new(Semaphore::new(MAX_LOOKUPS_PER_CONNECTION)),
            engine: Arc::clone(&self.engine),
        }
    }
}

/// Clones share one connection's allowance across all its TCP/UDP requests.
#[derive(Clone)]
pub(crate) struct TargetResolver {
    global: Arc<Semaphore>,
    local: Arc<Semaphore>,
    engine: Arc<ResolverEngine>,
}

impl TargetResolver {
    pub(crate) async fn lookup(&self, host: String, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        match self.engine.as_ref() {
            ResolverEngine::System { ip_strategy } => {
                let ip_strategy = *ip_strategy;
                let addresses = self
                    .run(move || {
                        (host.as_str(), port)
                            .to_socket_addrs()
                            .map(Iterator::collect)
                    })
                    .await?;
                Ok(apply_socket_addr_strategy_preserving_unspecified(
                    &addresses,
                    ip_strategy,
                ))
            }
            ResolverEngine::Async {
                ip_strategy,
                query_timeout,
                use_hosts_file,
                hosts,
                search,
                ndots,
                custom_upstreams,
                upstreams,
                cache,
            } => {
                if *use_hosts_file && let Some(host_ips) = hosts.lookup(&host) {
                    let filtered = apply_strategy_preserving_unspecified(host_ips, *ip_strategy);
                    if filtered.is_empty() {
                        return Err(io::Error::new(
                            ErrorKind::NotFound,
                            "no matching address family in hosts table",
                        ));
                    }
                    return Ok(filtered
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }

                let candidates = candidate_names(&host, search, *ndots, *custom_upstreams)?;
                if let Some(cache) = cache.as_ref()
                    && let Some(cached) = try_resolve_candidates_from_cache(
                        &candidates,
                        *ip_strategy,
                        cache,
                        tokio::time::Instant::now(),
                    )
                {
                    return cached.map(|addresses| {
                        addresses
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect()
                    });
                }

                let permits = ResolverPermitGuard::acquire(
                    Arc::clone(&self.local),
                    Arc::clone(&self.global),
                    LookupMode::Async,
                )
                .await;

                let result = async {
                    let mut saw_authoritative_empty = false;
                    let mut last_error: Option<io::Error> = None;

                    for candidate in candidates {
                        match query_candidate_cached(
                            cache.as_ref(),
                            &candidate,
                            *ip_strategy,
                            upstreams,
                            *query_timeout,
                        )
                        .await
                        {
                            Ok(addresses) if !addresses.is_empty() => {
                                return Ok(addresses
                                    .into_iter()
                                    .map(|ip| SocketAddr::new(ip, port))
                                    .collect());
                            }
                            Ok(_) => saw_authoritative_empty = true,
                            // Never mask an incomplete DNS snapshot behind an empty
                            // result or another search suffix.
                            Err(ExchangeError::SnapshotIncomplete(error)) => return Err(error),
                            Err(ExchangeError::Io(error)) => last_error = Some(error),
                        }
                    }

                    if saw_authoritative_empty {
                        Err(io::Error::new(
                            ErrorKind::NotFound,
                            "DNS resolution returned no addresses",
                        ))
                    } else {
                        Err(last_error.unwrap_or_else(|| io::Error::other("DNS resolution failed")))
                    }
                }
                .await;

                let outcome = match &result {
                    Ok(_) => LookupOutcome::Success,
                    Err(error) if error.kind() == ErrorKind::TimedOut => LookupOutcome::Timeout,
                    Err(_) => LookupOutcome::UpstreamError,
                };
                permits.complete(outcome);
                result
            }
        }
    }

    async fn run<F>(&self, lookup: F) -> io::Result<Vec<SocketAddr>>
    where
        F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
    {
        let permits = ResolverPermitGuard::acquire(
            Arc::clone(&self.local),
            Arc::clone(&self.global),
            LookupMode::BlockingSystem,
        )
        .await;
        let blocking_permits = permits.into_blocking();
        tokio::task::spawn_blocking(move || {
            // getaddrinfo cannot be cancelled. Both permits belong to this
            // blocking closure, even if its caller times out or disconnects.
            let _permits = blocking_permits;
            lookup()
        })
        .await
        .map_err(io::Error::other)?
    }
}

struct ResolverPermitGuard {
    permits: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
    mode: LookupMode,
}

impl ResolverPermitGuard {
    async fn acquire(local: Arc<Semaphore>, global: Arc<Semaphore>, mode: LookupMode) -> Self {
        // Take the local slot first: a connection waiting for its own capacity
        // must not reserve capacity from other connections. Dropping during the
        // subsequent `global` wait releases only `local`.
        let local = local
            .acquire_owned()
            .await
            .expect("resolver budget is never closed");
        let global = global
            .acquire_owned()
            .await
            .expect("resolver budget is never closed");
        Self {
            permits: Some((local, global)),
            mode,
        }
    }

    fn complete(mut self, outcome: LookupOutcome) {
        debug_assert_eq!(
            permit_release_timing(self.mode, outcome),
            PermitReleaseTiming::Immediate
        );
        drop(self.permits.take());
    }

    fn into_blocking(mut self) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        debug_assert_eq!(
            permit_release_timing(self.mode, LookupOutcome::Cancelled),
            PermitReleaseTiming::DeferredUntilBlockingExit
        );
        self.permits.take()
    }
}

impl Drop for ResolverPermitGuard {
    fn drop(&mut self) {
        if self.permits.is_some() {
            debug_assert_eq!(
                permit_release_timing(self.mode, LookupOutcome::Cancelled),
                PermitReleaseTiming::Immediate
            );
        }
    }
}

fn candidate_names(
    host: &str,
    search: &[String],
    ndots: usize,
    custom_upstreams: bool,
) -> io::Result<Vec<String>> {
    let normalized =
        normalize_dns_name(host).map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?;
    if custom_upstreams || host.ends_with('.') || search.is_empty() {
        return Ok(vec![normalized]);
    }

    let dots = normalized.bytes().filter(|byte| *byte == b'.').count();
    let mut suffixed = Vec::with_capacity(search.len());
    for suffix in search {
        let combined = format!("{normalized}.{suffix}");
        if let Ok(valid) = normalize_dns_name(&combined)
            && !suffixed.contains(&valid)
        {
            suffixed.push(valid);
        }
    }

    let mut out = Vec::with_capacity(1 + suffixed.len());
    if dots >= ndots {
        out.push(normalized);
        out.extend(suffixed);
    } else {
        out.extend(suffixed);
        out.push(normalized);
    }
    Ok(out)
}

/// Resolution outcome for the current caller, kept separate from whether the
/// response is eligible for caching (`FailoverOutcome::cache_ttl`).
enum ResolutionData {
    Addresses(Vec<IpAddr>),
    Empty,
}

struct FailoverOutcome {
    data: ResolutionData,
    /// Validated wire cache TTL after RFC 2181 §8 normalization and any RFC 8484
    /// DoH `Age` subtraction. `None` or `Some(0)` means do not store in cache.
    cache_ttl: Option<u32>,
}

fn cache_family_order(strategy: DnsIpStrategy) -> CacheFamilyOrder {
    match strategy {
        DnsIpStrategy::Ipv6First => CacheFamilyOrder::Ipv6First,
        DnsIpStrategy::Ipv4First => CacheFamilyOrder::Ipv4First,
        DnsIpStrategy::Ipv4Only => CacheFamilyOrder::Ipv4Only,
        DnsIpStrategy::Ipv6Only => CacheFamilyOrder::Ipv6Only,
    }
}

fn cache_family_state(entry: Option<&CacheValue>) -> CachedFamilyState {
    match entry {
        None => CachedFamilyState::Miss,
        Some(CacheValue::Negative) => CachedFamilyState::Negative,
        Some(CacheValue::Addresses(addrs)) if addrs.is_empty() => CachedFamilyState::Negative,
        Some(CacheValue::Addresses(_)) => CachedFamilyState::Positive,
    }
}

fn try_resolve_candidates_from_cache(
    candidates: &[String],
    ip_strategy: DnsIpStrategy,
    cache: &SharedDnsCache,
    now: tokio::time::Instant,
) -> Option<io::Result<Vec<IpAddr>>> {
    let order = cache_family_order(ip_strategy);
    let mut saw_authoritative_empty = false;
    for candidate in candidates {
        let v4 = if matches!(order, CacheFamilyOrder::Ipv6Only) {
            None
        } else {
            cache.get(candidate, RecordType::A, now)
        };
        let v6 = if matches!(order, CacheFamilyOrder::Ipv4Only) {
            None
        } else {
            cache.get(candidate, RecordType::Aaaa, now)
        };
        let decision = resolve_cached_dual_stack(
            order,
            cache_family_state(v4.as_ref()),
            cache_family_state(v6.as_ref()),
        );
        let addresses = match decision {
            CachedDualStackDecision::CacheMiss => return None,
            CachedDualStackDecision::AuthoritativeEmpty => Vec::new(),
            CachedDualStackDecision::V4Only => match v4 {
                Some(CacheValue::Addresses(addrs)) => addrs.to_vec(),
                _ => Vec::new(),
            },
            CachedDualStackDecision::V6Only => match v6 {
                Some(CacheValue::Addresses(addrs)) => addrs.to_vec(),
                _ => Vec::new(),
            },
            CachedDualStackDecision::V4ThenV6 => match (v4, v6) {
                (Some(a), Some(b)) => combine_cached_families(a, b),
                _ => return None,
            },
            CachedDualStackDecision::V6ThenV4 => match (v6, v4) {
                (Some(a), Some(b)) => combine_cached_families(a, b),
                _ => return None,
            },
        };
        if !addresses.is_empty() {
            return Some(Ok(addresses));
        }
        saw_authoritative_empty = true;
    }
    saw_authoritative_empty.then(|| {
        Err(io::Error::new(
            ErrorKind::NotFound,
            "DNS resolution returned no addresses",
        ))
    })
}

fn combine_cached_families(first: CacheValue, second: CacheValue) -> Vec<IpAddr> {
    let mut combined = Vec::new();
    if let CacheValue::Addresses(addrs) = first {
        combined.extend_from_slice(&addrs);
    }
    if let CacheValue::Addresses(addrs) = second {
        combined.extend_from_slice(&addrs);
    }
    dedup_ips(combined)
}

async fn query_candidate_cached(
    cache: Option<&Arc<SharedDnsCache>>,
    host: &str,
    ip_strategy: DnsIpStrategy,
    upstreams: &[UpstreamTransport],
    query_timeout: Duration,
) -> Result<Vec<IpAddr>, ExchangeError> {
    match ip_strategy {
        DnsIpStrategy::Ipv4Only => {
            match query_qtype_cached(cache, host, RecordType::A, upstreams, query_timeout)
                .await?
                .data
            {
                ResolutionData::Addresses(addresses) => Ok(dedup_ips(addresses)),
                ResolutionData::Empty => Ok(Vec::new()),
            }
        }
        DnsIpStrategy::Ipv6Only => {
            match query_qtype_cached(cache, host, RecordType::Aaaa, upstreams, query_timeout)
                .await?
                .data
            {
                ResolutionData::Addresses(addresses) => Ok(dedup_ips(addresses)),
                ResolutionData::Empty => Ok(Vec::new()),
            }
        }
        DnsIpStrategy::Ipv4First => {
            let (res_v4, res_v6) = tokio::join!(
                query_qtype_cached(cache, host, RecordType::A, upstreams, query_timeout),
                query_qtype_cached(cache, host, RecordType::Aaaa, upstreams, query_timeout),
            );
            combine_dual_stack(res_v4, res_v6)
        }
        DnsIpStrategy::Ipv6First => {
            let (res_v6, res_v4) = tokio::join!(
                query_qtype_cached(cache, host, RecordType::Aaaa, upstreams, query_timeout),
                query_qtype_cached(cache, host, RecordType::A, upstreams, query_timeout),
            );
            combine_dual_stack(res_v6, res_v4)
        }
    }
}

async fn query_qtype_cached(
    cache: Option<&Arc<SharedDnsCache>>,
    host: &str,
    qtype: RecordType,
    upstreams: &[UpstreamTransport],
    query_timeout: Duration,
) -> Result<FailoverOutcome, ExchangeError> {
    let Some(cache) = cache else {
        return query_with_failover(host, qtype, upstreams, query_timeout).await;
    };

    loop {
        let now = tokio::time::Instant::now();
        match cache.lookup_or_join(host, qtype, now) {
            LookupDecision::Hit(hit) => {
                return Ok(match hit {
                    CacheValue::Addresses(addrs) => FailoverOutcome {
                        data: ResolutionData::Addresses(addrs.to_vec()),
                        cache_ttl: None,
                    },
                    CacheValue::Negative => FailoverOutcome {
                        data: ResolutionData::Empty,
                        cache_ttl: None,
                    },
                });
            }
            LookupDecision::Leader(guard) => {
                let result = query_with_failover(host, qtype, upstreams, query_timeout).await;
                let now = tokio::time::Instant::now();
                match result {
                    Ok(FailoverOutcome {
                        data: ResolutionData::Addresses(addresses),
                        cache_ttl,
                    }) => {
                        let deduped = dedup_ips(addresses);
                        if deduped.is_empty() {
                            guard.complete_negative(cache_ttl, now);
                            return Ok(FailoverOutcome {
                                data: ResolutionData::Empty,
                                cache_ttl,
                            });
                        }
                        let shared: Arc<[IpAddr]> = Arc::from(deduped.clone());
                        guard.complete_positive(shared, cache_ttl, now);
                        return Ok(FailoverOutcome {
                            data: ResolutionData::Addresses(deduped),
                            cache_ttl,
                        });
                    }
                    Ok(FailoverOutcome {
                        data: ResolutionData::Empty,
                        cache_ttl,
                    }) => {
                        guard.complete_negative(cache_ttl, now);
                        return Ok(FailoverOutcome {
                            data: ResolutionData::Empty,
                            cache_ttl,
                        });
                    }
                    Err(ExchangeError::SnapshotIncomplete(error)) => {
                        let msg = error.to_string();
                        guard.complete_error(InFlightOutcome::SnapshotIncomplete(msg), now);
                        return Err(ExchangeError::SnapshotIncomplete(error));
                    }
                    Err(ExchangeError::Io(error)) if error.kind() == ErrorKind::TimedOut => {
                        let msg = error.to_string();
                        guard.complete_error(InFlightOutcome::TimedOut(msg), now);
                        return Err(ExchangeError::Io(error));
                    }
                    Err(ExchangeError::Io(error)) => {
                        let kind = error.kind();
                        let msg = error.to_string();
                        guard.complete_error(InFlightOutcome::IoError(kind, msg), now);
                        return Err(ExchangeError::Io(error));
                    }
                }
            }
            LookupDecision::Follower(waiter) => match waiter.wait().await {
                InFlightOutcome::LeaderCancelled => continue,
                InFlightOutcome::Addresses(addrs) => {
                    return Ok(FailoverOutcome {
                        data: ResolutionData::Addresses(addrs.to_vec()),
                        cache_ttl: None,
                    });
                }
                InFlightOutcome::Negative => {
                    return Ok(FailoverOutcome {
                        data: ResolutionData::Empty,
                        cache_ttl: None,
                    });
                }
                InFlightOutcome::SnapshotIncomplete(msg) => {
                    return Err(ExchangeError::SnapshotIncomplete(io::Error::new(
                        ErrorKind::InvalidData,
                        msg,
                    )));
                }
                InFlightOutcome::TimedOut(msg) => {
                    return Err(ExchangeError::Io(io::Error::new(ErrorKind::TimedOut, msg)));
                }
                InFlightOutcome::IoError(kind, msg) => {
                    return Err(ExchangeError::Io(io::Error::new(kind, msg)));
                }
            },
        }
    }
}

fn classify_dual_stack_family(result: &Result<FailoverOutcome, ExchangeError>) -> DualStackFamily {
    match result {
        Ok(FailoverOutcome {
            data: ResolutionData::Addresses(addresses),
            ..
        }) if !addresses.is_empty() => DualStackFamily::Addresses,
        Ok(_) => DualStackFamily::Empty,
        Err(ExchangeError::SnapshotIncomplete(_)) => DualStackFamily::SnapshotIncomplete,
        Err(ExchangeError::Io(error)) if error.kind() == ErrorKind::TimedOut => {
            DualStackFamily::TimedOut
        }
        Err(ExchangeError::Io(_)) => DualStackFamily::OtherError,
    }
}

fn extract_dual_stack_addresses(result: Result<FailoverOutcome, ExchangeError>) -> Vec<IpAddr> {
    match result {
        Ok(FailoverOutcome {
            data: ResolutionData::Addresses(addresses),
            ..
        }) => dedup_ips(addresses),
        _ => Vec::new(),
    }
}

fn extract_dual_stack_error(result: Result<FailoverOutcome, ExchangeError>) -> ExchangeError {
    match result {
        Err(error) => error,
        Ok(_) => ExchangeError::Io(io::Error::other("unexpected dual-stack error state")),
    }
}

fn combine_dual_stack(
    first: Result<FailoverOutcome, ExchangeError>,
    second: Result<FailoverOutcome, ExchangeError>,
) -> Result<Vec<IpAddr>, ExchangeError> {
    match combine_dual_stack_decision(
        classify_dual_stack_family(&first),
        classify_dual_stack_family(&second),
    ) {
        DualStackDecision::CombineBoth => {
            let mut combined = extract_dual_stack_addresses(first);
            combined.extend(extract_dual_stack_addresses(second));
            Ok(dedup_ips(combined))
        }
        DualStackDecision::TakeFirst => Ok(extract_dual_stack_addresses(first)),
        DualStackDecision::TakeSecond => Ok(extract_dual_stack_addresses(second)),
        DualStackDecision::FailFirst => Err(extract_dual_stack_error(first)),
        DualStackDecision::FailSecond => Err(extract_dual_stack_error(second)),
    }
}

fn classify_exchange_attempt(
    result: &Result<Result<crate::dns::DnsResponse, ExchangeError>, tokio::time::error::Elapsed>,
    truncated_error: &mut Option<io::Error>,
    last_error: &mut Option<io::Error>,
) -> ExchangeAttemptOutcome {
    match result {
        Ok(Ok(response)) => {
            if response.truncated {
                *truncated_error = Some(io::Error::new(
                    ErrorKind::InvalidData,
                    "upstream DNS returned truncated response",
                ));
            } else if !matches!(response.rcode.as_u8(), 0 | 3) {
                *last_error = Some(io::Error::other(format!(
                    "upstream DNS returned {:?}",
                    response.rcode
                )));
            }
            ExchangeAttemptOutcome::Response {
                truncated: response.truncated,
                rcode: response.rcode.as_u8(),
            }
        }
        Ok(Err(ExchangeError::SnapshotIncomplete(_))) => ExchangeAttemptOutcome::SnapshotIncomplete,
        Ok(Err(ExchangeError::Io(error))) => {
            let timed_out = error.kind() == ErrorKind::TimedOut;
            *last_error = Some(io::Error::new(error.kind(), error.to_string()));
            if timed_out {
                ExchangeAttemptOutcome::TimedOut
            } else {
                ExchangeAttemptOutcome::IoError
            }
        }
        Err(_) => {
            *last_error = Some(io::Error::new(
                ErrorKind::TimedOut,
                "upstream DNS query timed out",
            ));
            ExchangeAttemptOutcome::TimedOut
        }
    }
}

async fn query_with_failover(
    host: &str,
    qtype: RecordType,
    upstreams: &[UpstreamTransport],
    query_timeout: Duration,
) -> Result<FailoverOutcome, ExchangeError> {
    if upstreams.is_empty() {
        return Err(io::Error::new(ErrorKind::NotConnected, "no DNS upstreams configured").into());
    }

    let mut state = FailoverState::default();
    let mut truncated_error: Option<io::Error> = None;
    let mut last_error: Option<io::Error> = None;
    for upstream in upstreams {
        let deadline = tokio::time::Instant::now() + query_timeout;
        let result = tokio::time::timeout(query_timeout, upstream.exchange(host, qtype)).await;
        match state.on_attempt(
            classify_exchange_attempt(&result, &mut truncated_error, &mut last_error),
            upstream.tcp_fallback_addr().is_some(),
        ) {
            FailoverStep::AcceptAddresses => {
                if let Ok(Ok(response)) = result {
                    let data = if response.addresses.is_empty() {
                        ResolutionData::Empty
                    } else {
                        ResolutionData::Addresses(response.addresses)
                    };
                    return Ok(FailoverOutcome {
                        data,
                        cache_ttl: response.min_ttl,
                    });
                }
            }
            FailoverStep::AcceptNxDomain => {
                let cache_ttl = match result {
                    Ok(Ok(response)) => response.min_ttl,
                    _ => None,
                };
                return Ok(FailoverOutcome {
                    data: ResolutionData::Empty,
                    cache_ttl,
                });
            }
            FailoverStep::FailSnapshotIncomplete => {
                if let Ok(Err(error)) = result {
                    return Err(error);
                }
            }
            FailoverStep::RetryNextUpstream => {}
            FailoverStep::FallbackToTcp => {
                if let Some(addr) = upstream.tcp_fallback_addr() {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let tcp_result = tokio::time::timeout(
                        remaining,
                        Box::pin(transport::exchange_tcp(addr, host, qtype)),
                    )
                    .await;
                    match state.on_attempt(
                        classify_exchange_attempt(
                            &tcp_result,
                            &mut truncated_error,
                            &mut last_error,
                        ),
                        false,
                    ) {
                        FailoverStep::AcceptAddresses => {
                            if let Ok(Ok(response)) = tcp_result {
                                let data = if response.addresses.is_empty() {
                                    ResolutionData::Empty
                                } else {
                                    ResolutionData::Addresses(response.addresses)
                                };
                                return Ok(FailoverOutcome {
                                    data,
                                    cache_ttl: response.min_ttl,
                                });
                            }
                        }
                        FailoverStep::AcceptNxDomain => {
                            let cache_ttl = match tcp_result {
                                Ok(Ok(response)) => response.min_ttl,
                                _ => None,
                            };
                            return Ok(FailoverOutcome {
                                data: ResolutionData::Empty,
                                cache_ttl,
                            });
                        }
                        FailoverStep::FailSnapshotIncomplete => {
                            if let Ok(Err(error)) = tcp_result {
                                return Err(error);
                            }
                        }
                        FailoverStep::FallbackToTcp | FailoverStep::RetryNextUpstream => {}
                    }
                }
            }
        }
    }

    match state.on_exhausted() {
        FailoverExhausted::SnapshotIncomplete => Err(ExchangeError::SnapshotIncomplete(
            truncated_error.unwrap_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "upstream DNS returned truncated response",
                )
            }),
        )),
        FailoverExhausted::TimedOut => Err(ExchangeError::Io(last_error.unwrap_or_else(|| {
            io::Error::new(ErrorKind::TimedOut, "upstream DNS query timed out")
        }))),
        FailoverExhausted::IoError => {
            Err(ExchangeError::Io(last_error.unwrap_or_else(|| {
                io::Error::other("all DNS upstreams failed")
            })))
        }
    }
}

fn preserve_unspecified<T: Copy + PartialEq>(
    items: &[T],
    mut selected: Vec<T>,
    ip_of: impl Fn(T) -> IpAddr,
) -> Vec<T> {
    for &item in items {
        if ip_of(item).to_canonical().is_unspecified() && !selected.contains(&item) {
            selected.push(item);
        }
    }
    selected
}

fn apply_strategy_preserving_unspecified(ips: &[IpAddr], strategy: DnsIpStrategy) -> Vec<IpAddr> {
    let selected = apply_ip_strategy(ips, strategy);
    preserve_unspecified(ips, selected, |ip| ip)
}

fn apply_socket_addr_strategy_preserving_unspecified(
    addrs: &[SocketAddr],
    strategy: DnsIpStrategy,
) -> Vec<SocketAddr> {
    let selected = strategy::apply_ip_strategy_socket_addrs(addrs, to_ip_family_order(strategy));
    preserve_unspecified(addrs, selected, |addr| addr.ip())
}

fn to_ip_family_order(strategy: DnsIpStrategy) -> IpFamilyOrder {
    match strategy {
        DnsIpStrategy::Ipv6First => IpFamilyOrder::Ipv6First,
        DnsIpStrategy::Ipv4First => IpFamilyOrder::Ipv4First,
        DnsIpStrategy::Ipv4Only => IpFamilyOrder::Ipv4Only,
        DnsIpStrategy::Ipv6Only => IpFamilyOrder::Ipv6Only,
    }
}

fn apply_ip_strategy(ips: &[IpAddr], strategy: DnsIpStrategy) -> Vec<IpAddr> {
    strategy::apply_ip_strategy(ips, to_ip_family_order(strategy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use boring::asn1::Asn1Time;
    use boring::bn::BigNum;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::{PKey, Private};
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
    use boring::x509::{X509, X509NameBuilder};
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::task::JoinHandle;

    const MAX_LOOKUPS: usize = 128;

    fn test_system_engine(ip_strategy: DnsIpStrategy) -> Arc<ResolverEngine> {
        Arc::new(ResolverEngine::System { ip_strategy })
    }

    #[tokio::test]
    async fn cancelled_lookup_keeps_both_slots_until_the_blocking_call_ends() {
        let resolver = TargetResolver {
            global: Arc::new(Semaphore::new(1)),
            local: Arc::new(Semaphore::new(1)),
            engine: test_system_engine(DnsIpStrategy::Ipv6First),
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let owned = resolver.clone();
        let task = tokio::spawn(async move {
            owned
                .run(move || {
                    let _ = started_tx.send(());
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(Vec::new())
                })
                .await
        });
        started_rx.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(resolver.local.available_permits(), 0);
        assert_eq!(resolver.global.available_permits(), 0);
        release_tx.send(()).unwrap();
        let local = tokio::time::timeout(Duration::from_secs(2), resolver.local.acquire())
            .await
            .unwrap()
            .unwrap();
        let global = tokio::time::timeout(Duration::from_secs(2), resolver.global.acquire())
            .await
            .unwrap()
            .unwrap();
        drop((local, global));
    }

    #[tokio::test]
    async fn cancelling_a_wait_for_global_capacity_returns_the_local_slot() {
        let budget = ResolverBudget::default();
        let resolver = budget.connection();
        let _occupied = budget
            .global
            .acquire_many(MAX_LOOKUPS as u32)
            .await
            .unwrap();
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&called);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                resolver.run(move || {
                    observed.store(true, Ordering::SeqCst);
                    Ok(Vec::new())
                })
            )
            .await
            .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(
            resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION
        );
    }

    #[tokio::test]
    async fn waiting_for_local_capacity_does_not_take_a_global_slot() {
        let budget = ResolverBudget::default();
        let busy = budget.connection();
        let other = budget.connection();
        let _occupied = busy
            .local
            .acquire_many(MAX_LOOKUPS_PER_CONNECTION as u32)
            .await
            .unwrap();
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = Arc::clone(&called);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                busy.run(move || {
                    observed.store(true, Ordering::SeqCst);
                    Ok(Vec::new())
                })
            )
            .await
            .is_err()
        );
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(budget.global.available_permits(), MAX_LOOKUPS);
        assert!(other.run(|| Ok(Vec::new())).await.is_ok());
    }

    #[test]
    fn ip_strategy_orders_and_filters_addresses() {
        let v4_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v4_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let mixed = [v4_a, v6_a, v4_b, v4_a];

        assert_eq!(
            apply_ip_strategy(&mixed, DnsIpStrategy::Ipv6First),
            vec![v6_a, v4_a, v4_b]
        );
        assert_eq!(
            apply_ip_strategy(&mixed, DnsIpStrategy::Ipv4First),
            vec![v4_a, v4_b, v6_a]
        );
        assert_eq!(
            apply_ip_strategy(&mixed, DnsIpStrategy::Ipv4Only),
            vec![v4_a, v4_b]
        );
        assert_eq!(
            apply_ip_strategy(&mixed, DnsIpStrategy::Ipv6Only),
            vec![v6_a]
        );
    }

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn p256_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn generate_ca_and_leaf(
        dir: &std::path::Path,
        dns_san: &str,
        ip_san: IpAddr,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let ca_key = p256_key();
        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name.append_entry_by_text("CN", "DNS Test CA").unwrap();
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
        let bc = BasicConstraints::new().critical().ca().build().unwrap();
        ca_builder.append_extension(&bc).unwrap();
        let ku = KeyUsage::new().key_cert_sign().crl_sign().build().unwrap();
        ca_builder.append_extension(&ku).unwrap();
        ca_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca_builder.build();

        let leaf_key = p256_key();
        let mut leaf_name = X509NameBuilder::new().unwrap();
        leaf_name.append_entry_by_text("CN", dns_san).unwrap();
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
        san.dns(dns_san);
        san.ip(&ip_san.to_string());
        let san_ext = san
            .build(&leaf_builder.x509v3_context(Some(&ca_cert), None))
            .unwrap();
        leaf_builder.append_extension(&san_ext).unwrap();
        leaf_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let leaf_cert = leaf_builder.build();

        let ca_path = dir.join("ca.crt");
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        std::fs::write(&ca_path, ca_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&cert_path, leaf_cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, leaf_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (ca_path, cert_path, key_path)
    }

    fn mock_dns_answer(query: &[u8], v4: Ipv4Addr, v6: Ipv6Addr, force_tc: bool) -> Vec<u8> {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            let len = usize::from(query[pos]);
            pos += 1 + len;
        }
        pos += 1; // root
        let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
        let qclass = u16::from_be_bytes([query[pos + 2], query[pos + 3]]);
        let question_slice = &query[12..pos + 4];

        let mut resp = Vec::new();
        resp.extend_from_slice(&id.to_be_bytes());
        let flags: u16 = if force_tc { 0x8380 } else { 0x8180 };
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        resp.extend_from_slice(&u16::from(!force_tc && (qtype == 1 || qtype == 28)).to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(question_slice);

        if !force_tc && qclass == 1 {
            if qtype == 1 {
                resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
                resp.extend_from_slice(&1_u16.to_be_bytes());
                resp.extend_from_slice(&1_u16.to_be_bytes());
                resp.extend_from_slice(&60_u32.to_be_bytes());
                resp.extend_from_slice(&4_u16.to_be_bytes());
                resp.extend_from_slice(&v4.octets());
            } else if qtype == 28 {
                resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
                resp.extend_from_slice(&28_u16.to_be_bytes());
                resp.extend_from_slice(&1_u16.to_be_bytes());
                resp.extend_from_slice(&60_u32.to_be_bytes());
                resp.extend_from_slice(&16_u16.to_be_bytes());
                resp.extend_from_slice(&v6.octets());
            }
        }
        resp
    }

    async fn spawn_mock_udp_and_tcp_dns(
        v4: Ipv4Addr,
        v6: Ipv6Addr,
        udp_forces_tc: bool,
    ) -> (SocketAddr, SocketAddr, JoinHandle<()>, JoinHandle<()>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                let resp = mock_dns_answer(&buf[..len], v4, v6, udp_forces_tc);
                let _ = udp.send_to(&resp, peer).await;
            }
        });
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let resp = mock_dns_answer(&q, v4, v6, false);
                        let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = stream.write_all(&resp).await;
                    }
                });
            }
        });
        (udp_addr, tcp_addr, udp_task, tcp_task)
    }

    #[tokio::test]
    async fn udp_tcp_fallback_and_upstream_failover_work() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let v4 = Ipv4Addr::new(198, 51, 100, 10);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
        let (udp_addr, tcp_addr, udp_task, tcp_task) =
            spawn_mock_udp_and_tcp_dns(v4, v6, false).await;

        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4First,
            query_timeout_secs: 1,
            use_hosts_file: false,
            upstreams: vec![
                format!("udp://{silent_addr}"),
                format!("udp://{udp_addr}"),
                format!("tcp://{tcp_addr}"),
            ],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&dns).unwrap();
        let resolver = budget.connection();
        let addrs = resolver
            .lookup("app.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(IpAddr::V4(v4), 443),
                SocketAddr::new(IpAddr::V6(v6), 443)
            ]
        );

        // Verify UDP TC-bit triggers automatic TCP retry on the same address.
        let both_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let both_addr = both_udp.local_addr().unwrap();
        let both_tcp = TcpListener::bind(both_addr).await.unwrap();
        let tc_udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = both_udp.recv_from(&mut buf).await {
                let resp = mock_dns_answer(&buf[..len], v4, v6, true);
                let _ = both_udp.send_to(&resp, peer).await;
            }
        });
        let tc_tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = both_tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_ok() {
                        let mut q = vec![0_u8; usize::from(u16::from_be_bytes(len_buf))];
                        if stream.read_exact(&mut q).await.is_ok() {
                            let resp = mock_dns_answer(&q, v4, v6, false);
                            let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                            let _ = stream.write_all(&resp).await;
                        }
                    }
                });
            }
        });

        let tc_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 2,
            use_hosts_file: false,
            upstreams: vec![format!("udp://{both_addr}")],
            ..DnsSection::default()
        };
        let tc_resolver = ResolverBudget::from_config(&tc_dns).unwrap().connection();
        let addrs = tc_resolver
            .lookup("tc.example.test".into(), 80)
            .await
            .unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(v4), 80)]);

        udp_task.abort();
        tcp_task.abort();
        tc_udp_task.abort();
        tc_tcp_task.abort();
    }

    #[tokio::test]
    async fn cancelled_async_lookup_releases_slots_immediately() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = DnsSection {
            mode: DnsMode::Async,
            query_timeout_secs: 10,
            max_concurrent_lookups: 1,
            use_hosts_file: false,
            upstreams: vec![format!("udp://{}", silent.local_addr().unwrap())],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&dns).unwrap();
        let resolver = budget.connection();
        let owned = resolver.clone();
        let task = tokio::spawn(async move { owned.lookup("slow.example.test".into(), 443).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(budget.global.available_permits(), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(budget.global.available_permits(), 1);
        assert_eq!(
            resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION
        );
    }

    #[tokio::test]
    async fn dot_doh_and_doq_upstreams_resolve_and_enforce_tls_identity() {
        let dir = ScratchDir::new("dns-tls-test");
        let (ca_path, cert_path, key_path) =
            generate_ca_and_leaf(&dir.0, "dns.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let v4 = Ipv4Addr::new(203, 0, 113, 42);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);

        // 1. Mock DoT server (also exercises pooled connection reuse).
        let mut dot_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        dot_builder.set_certificate_chain_file(&cert_path).unwrap();
        dot_builder
            .set_private_key_file(&key_path, boring::ssl::SslFiletype::PEM)
            .unwrap();
        let dot_acceptor = Arc::new(dot_builder.build());
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        let dot_accepts = Arc::new(AtomicUsize::new(0));
        let dot_accepts_srv = Arc::clone(&dot_accepts);
        let dot_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = dot_listener.accept().await {
                let acceptor = Arc::clone(&dot_acceptor);
                dot_accepts_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let mut len_buf = [0_u8; 2];
                    while tls.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if tls.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let resp = mock_dns_answer(&q, v4, v6, false);
                        let _ = tls.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        let dot_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv6First,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("tls://{dot_addr}#dns.example.test")],
            ..DnsSection::default()
        };
        let dot_resolver = ResolverBudget::from_config(&dot_dns).unwrap().connection();
        let addrs = dot_resolver
            .lookup("dot.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(IpAddr::V6(v6), 443),
                SocketAddr::new(IpAddr::V4(v4), 443)
            ]
        );

        let dot_ip_san_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("tls://{dot_addr}")],
            ..DnsSection::default()
        };
        let dot_ip_san = ResolverBudget::from_config(&dot_ip_san_dns)
            .unwrap()
            .connection();
        let addrs = dot_ip_san
            .lookup("dot2.example.test".into(), 80)
            .await
            .unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(v4), 80)]);

        let bad_dot_dns = DnsSection {
            mode: DnsMode::Async,
            query_timeout_secs: 2,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("tls://{dot_addr}#wrong.example.test")],
            ..DnsSection::default()
        };
        let bad_dot = ResolverBudget::from_config(&bad_dot_dns)
            .unwrap()
            .connection();
        assert!(
            bad_dot
                .lookup("fail.example.test".into(), 443)
                .await
                .is_err()
        );

        // 2. Mock DoH H2 server.
        let mut doh_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        doh_builder.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
        doh_builder.set_alpn_select_callback(|_, client| {
            boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        doh_builder.set_certificate_chain_file(&cert_path).unwrap();
        doh_builder
            .set_private_key_file(&key_path, boring::ssl::SslFiletype::PEM)
            .unwrap();
        let doh_acceptor = Arc::new(doh_builder.build());
        let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh_listener.local_addr().unwrap();
        let doh_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = doh_listener.accept().await {
                let acceptor = Arc::clone(&doh_acceptor);
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut q = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                q.extend_from_slice(&chunk);
                            }
                            let resp = mock_dns_answer(&q, v4, v6, false);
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

        let doh_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4First,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("https://{doh_addr}/dns-query#dns.example.test")],
            ..DnsSection::default()
        };
        let doh_resolver = ResolverBudget::from_config(&doh_dns).unwrap().connection();
        let (r1, r2, r3, r4) = tokio::join!(
            doh_resolver.lookup("doh1.example.test".into(), 443),
            doh_resolver.lookup("doh2.example.test".into(), 443),
            doh_resolver.lookup("doh3.example.test".into(), 443),
            doh_resolver.lookup("doh4.example.test".into(), 443),
        );
        let expected_dual = vec![
            SocketAddr::new(IpAddr::V4(v4), 443),
            SocketAddr::new(IpAddr::V6(v6), 443),
        ];
        assert_eq!(r1.unwrap(), expected_dual);
        assert_eq!(r2.unwrap(), expected_dual);
        assert_eq!(r3.unwrap(), expected_dual);
        assert_eq!(r4.unwrap(), expected_dual);

        // 3. Mock DoH HTTP/1.1 fallback server.
        let mut h1_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        h1_builder.set_alpn_select_callback(|_, client| {
            boring::ssl::select_next_proto(b"\x08http/1.1", client)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        h1_builder.set_certificate_chain_file(&cert_path).unwrap();
        h1_builder
            .set_private_key_file(&key_path, boring::ssl::SslFiletype::PEM)
            .unwrap();
        let h1_acceptor = Arc::new(h1_builder.build());
        let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = h1_listener.accept().await {
                let acceptor = Arc::clone(&h1_acceptor);
                tokio::spawn(async move {
                    let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let mut req_buf = Vec::new();
                    let mut tmp = [0_u8; 4096];
                    loop {
                        let Ok(n) = tls.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&req_buf[..pos]).unwrap();
                            let clen = headers
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                })
                                .unwrap();
                            if req_buf.len() >= pos + 4 + clen {
                                let q = &req_buf[pos + 4..pos + 4 + clen];
                                let resp = mock_dns_answer(q, v4, v6, false);
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    resp.len()
                                );
                                let _ = tls.write_all(head.as_bytes()).await;
                                let _ = tls.write_all(&resp).await;
                                let _ = tls.flush().await;
                                break;
                            }
                        }
                    }
                });
            }
        });

        let h1_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("https://{h1_addr}/custom#dns.example.test")],
            ..DnsSection::default()
        };
        let h1_resolver = ResolverBudget::from_config(&h1_dns).unwrap().connection();
        let addrs = h1_resolver
            .lookup("h1.example.test".into(), 8443)
            .await
            .unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(v4), 8443)]);

        // 4. Mock DoQ server.
        let doq_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let doq_addr = doq_socket.local_addr().unwrap();
        let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        qcfg.load_cert_chain_from_pem_file(cert_path.to_str().unwrap())
            .unwrap();
        qcfg.load_priv_key_from_pem_file(key_path.to_str().unwrap())
            .unwrap();
        qcfg.set_application_protos(&[b"doq"]).unwrap();
        qcfg.set_initial_max_streams_bidi(4);
        qcfg.set_initial_max_data(256 * 1024);
        qcfg.set_initial_max_stream_data_bidi_local(65_538);
        qcfg.set_initial_max_stream_data_bidi_remote(65_538);
        let doq_handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let doq_handshakes_srv = Arc::clone(&doq_handshakes);
        let doq_task = tokio::spawn(async move {
            struct MockDoqConn {
                quic: quiche::Connection,
                reqs: std::collections::HashMap<u64, Vec<u8>>,
                replied: std::collections::HashSet<u64>,
            }
            let mut conns: std::collections::HashMap<SocketAddr, MockDoqConn> =
                std::collections::HashMap::new();
            let mut next_scid: u64 = 1;
            let mut in_buf = [0_u8; 2048];
            let mut out_buf = [0_u8; 1350];
            let mut stream_buf = [0_u8; 4096];
            loop {
                tokio::select! {
                    Ok((len, peer)) = doq_socket.recv_from(&mut in_buf) => {
                        let entry = conns.entry(peer).or_insert_with(|| {
                            doq_handshakes_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let _hdr = quiche::Header::from_slice(&mut in_buf[..len], 16).unwrap();
                            let mut scid_bytes = [0_u8; 16];
                            scid_bytes[..8].copy_from_slice(&next_scid.to_be_bytes());
                            next_scid += 1;
                            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                            let c = quiche::accept(&scid, None, doq_addr, peer, &mut qcfg).unwrap();
                            MockDoqConn {
                                quic: c,
                                reqs: std::collections::HashMap::new(),
                                replied: std::collections::HashSet::new(),
                            }
                        });
                        let _ = entry.quic.recv(&mut in_buf[..len], quiche::RecvInfo { from: peer, to: doq_addr });
                        if entry.quic.is_established() {
                            let readable: Vec<u64> = entry.quic.readable().collect();
                            for sid in readable {
                                if entry.replied.contains(&sid) {
                                    continue;
                                }
                                let req_bytes = entry.reqs.entry(sid).or_default();
                                while let Ok((n, _fin)) = entry.quic.stream_recv(sid, &mut stream_buf) {
                                    req_bytes.extend_from_slice(&stream_buf[..n]);
                                    if req_bytes.len() >= 2 {
                                        let qlen = usize::from(u16::from_be_bytes([req_bytes[0], req_bytes[1]]));
                                        if req_bytes.len() >= 2 + qlen {
                                            let resp = mock_dns_answer(&req_bytes[2..2 + qlen], v4, v6, false);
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
                            let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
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
                                let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                            }
                        }
                    }
                }
            }
        });

        let doq_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4First,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path.clone()),
            upstreams: vec![format!("quic://{doq_addr}#dns.example.test")],
            ..DnsSection::default()
        };
        let doq_resolver = ResolverBudget::from_config(&doq_dns).unwrap().connection();
        let addrs = doq_resolver
            .lookup("doq.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(IpAddr::V4(v4), 443),
                SocketAddr::new(IpAddr::V6(v6), 443)
            ]
        );
        // Sequential and concurrent DoQ lookups must reuse one QUIC connection.
        let (r1, r2) = tokio::join!(
            doq_resolver.lookup("doq-a.example.test".into(), 443),
            doq_resolver.lookup("doq-b.example.test".into(), 443),
        );
        assert_eq!(r1.unwrap(), addrs);
        assert_eq!(r2.unwrap(), addrs);
        assert_eq!(
            doq_handshakes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "DoQ upstream should multiplex queries over a single QUIC connection"
        );

        let bad_doq_dns = DnsSection {
            mode: DnsMode::Async,
            query_timeout_secs: 2,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path),
            upstreams: vec![format!("quic://{doq_addr}#wrong.example.test")],
            ..DnsSection::default()
        };
        let bad_doq = ResolverBudget::from_config(&bad_doq_dns)
            .unwrap()
            .connection();
        assert!(
            bad_doq
                .lookup("doq-bad.example.test".into(), 443)
                .await
                .is_err()
        );

        dot_task.abort();
        doh_task.abort();
        h1_task.abort();
        doq_task.abort();
    }

    #[tokio::test]
    async fn doq_upstream_reconnects_transparently_after_server_close() {
        let v4 = Ipv4Addr::new(198, 51, 100, 91);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x91);
        let dir = ScratchDir::new("doq-reconnect");
        let (ca_path, cert_path, key_path) =
            generate_ca_and_leaf(&dir.0, "dns.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let doq_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let doq_addr = doq_socket.local_addr().unwrap();
        let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        qcfg.load_cert_chain_from_pem_file(cert_path.to_str().unwrap())
            .unwrap();
        qcfg.load_priv_key_from_pem_file(key_path.to_str().unwrap())
            .unwrap();
        qcfg.set_application_protos(&[b"doq"]).unwrap();
        qcfg.set_initial_max_streams_bidi(8);
        qcfg.set_initial_max_data(256 * 1024);
        qcfg.set_initial_max_stream_data_bidi_local(65_538);
        qcfg.set_initial_max_stream_data_bidi_remote(65_538);
        let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshakes_srv = Arc::clone(&handshakes);
        let doq_task = tokio::spawn(async move {
            let mut conns: std::collections::HashMap<
                SocketAddr,
                (quiche::Connection, Vec<u8>, bool),
            > = std::collections::HashMap::new();
            let mut next_scid: u64 = 1;
            let mut in_buf = [0_u8; 2048];
            let mut out_buf = [0_u8; 1350];
            let mut stream_buf = [0_u8; 4096];
            loop {
                tokio::select! {
                    Ok((len, peer)) = doq_socket.recv_from(&mut in_buf) => {
                        let (c, req_bytes, replied) = conns.entry(peer).or_insert_with(|| {
                            handshakes_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let _hdr = quiche::Header::from_slice(&mut in_buf[..len], 16).unwrap();
                            let mut scid_bytes = [0_u8; 16];
                            scid_bytes[..8].copy_from_slice(&next_scid.to_be_bytes());
                            next_scid += 1;
                            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                            let c = quiche::accept(&scid, None, doq_addr, peer, &mut qcfg).unwrap();
                            (c, Vec::new(), false)
                        });
                        let _ = c.recv(&mut in_buf[..len], quiche::RecvInfo { from: peer, to: doq_addr });
                        if !*replied && c.is_established() {
                            while let Ok((n, _fin)) = c.stream_recv(0, &mut stream_buf) {
                                req_bytes.extend_from_slice(&stream_buf[..n]);
                                if req_bytes.len() >= 2 {
                                    let qlen = usize::from(u16::from_be_bytes([req_bytes[0], req_bytes[1]]));
                                    if req_bytes.len() >= 2 + qlen {
                                        let resp = mock_dns_answer(&req_bytes[2..2 + qlen], v4, v6, false);
                                        let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
                                        framed.extend_from_slice(&resp);
                                        let _ = c.stream_send(0, &framed, true);
                                        while let Ok((n, to_info)) = c.send(&mut out_buf) {
                                            let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                                        }
                                        let _ = c.close(true, 0x0, b"done");
                                        *replied = true;
                                        break;
                                    }
                                }
                            }
                        }
                        while let Ok((n, to_info)) = c.send(&mut out_buf) {
                            let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                        }
                        if c.is_closed() {
                            conns.remove(&peer);
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(20)) => {
                        conns.retain(|_, (c, _, _)| {
                            c.on_timeout();
                            !c.is_closed()
                        });
                        for (c, _, _) in conns.values_mut() {
                            while let Ok((n, to_info)) = c.send(&mut out_buf) {
                                let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                            }
                        }
                    }
                }
            }
        });
        let doq_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 3,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path),
            upstreams: vec![format!("quic://{doq_addr}#dns.example.test")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&doq_dns).unwrap().connection();
        let expected = vec![SocketAddr::new(IpAddr::V4(v4), 443)];
        assert_eq!(
            resolver
                .lookup("one.example.test".into(), 443)
                .await
                .unwrap(),
            expected
        );
        // Wait for CONNECTION_CLOSE to settle, then verify the next query reconnects cleanly.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            resolver
                .lookup("two.example.test".into(), 443)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            handshakes.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "DoQ upstream must open a fresh connection after server close"
        );
        doq_task.abort();
    }

    #[tokio::test]
    async fn doq_handshake_drops_cancelled_queries_and_bounds_queue() {
        let dir = ScratchDir::new("doq-handshake-cancel");
        let (ca_path, _cert_path, _key_path) =
            generate_ca_and_leaf(&dir.0, "dns.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        // Bind a silent UDP socket that never responds to QUIC Initial packets.
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let doq_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 1,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path),
            upstreams: vec![format!("quic://{blackhole_addr}#dns.example.test")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&doq_dns).unwrap().connection();

        // Cancel 70 queries (> MAX_DOQ_IN_FLIGHT = 64) during the stalled handshake.
        for batch in 0..7 {
            let mut tasks = Vec::with_capacity(10);
            for i in 0..10 {
                let r = resolver.clone();
                let name = format!("cancel-{batch}-{i}.example.test");
                tasks.push(tokio::spawn(async move { r.lookup(name, 443).await }));
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            for task in tasks {
                task.abort();
            }
        }
        // A subsequent lookup must still fail cleanly with timeout instead of panicking or wedging.
        let err = tokio::time::timeout(
            Duration::from_secs(3),
            resolver.lookup("after-cancel.example.test".into(), 443),
        )
        .await
        .expect("lookup after cancelled handshake flood must not hang")
        .unwrap_err();
        assert!(
            err.kind() == ErrorKind::TimedOut,
            "expected timeout, got {err:?}"
        );
        drop(blackhole);
    }

    #[tokio::test]
    async fn doq_rejects_multi_response_and_trailing_bytes_and_accepts_delayed_fin() {
        use std::time::Instant;
        let dir = ScratchDir::new("doq-boundaries");
        let v4 = Ipv4Addr::new(198, 51, 100, 99);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99);
        let (ca_path, cert_path, key_path) =
            generate_ca_and_leaf(&dir.0, "dns.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let doq_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let doq_addr = doq_socket.local_addr().unwrap();
        let mut qcfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        qcfg.load_cert_chain_from_pem_file(cert_path.to_str().unwrap())
            .unwrap();
        qcfg.load_priv_key_from_pem_file(key_path.to_str().unwrap())
            .unwrap();
        qcfg.set_application_protos(&[b"doq"]).unwrap();
        qcfg.set_initial_max_streams_bidi(16);
        qcfg.set_initial_max_data(256 * 1024);
        qcfg.set_initial_max_stream_data_bidi_local(65_538);
        qcfg.set_initial_max_stream_data_bidi_remote(65_538);

        let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handshakes_srv = Arc::clone(&handshakes);
        let doq_task = tokio::spawn(async move {
            struct MockConn {
                quic: quiche::Connection,
                reqs: std::collections::HashMap<u64, Vec<u8>>,
                replied: std::collections::HashSet<u64>,
                delayed_fin: Option<(u64, Instant)>,
            }
            let mut conns: std::collections::HashMap<SocketAddr, MockConn> =
                std::collections::HashMap::new();
            let mut next_scid: u64 = 1;
            let mut in_buf = [0_u8; 2048];
            let mut out_buf = [0_u8; 1350];
            let mut stream_buf = [0_u8; 4096];
            loop {
                tokio::select! {
                    Ok((len, peer)) = doq_socket.recv_from(&mut in_buf) => {
                        let entry = conns.entry(peer).or_insert_with(|| {
                            handshakes_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let _hdr = quiche::Header::from_slice(&mut in_buf[..len], 16).unwrap();
                            let mut scid_bytes = [0_u8; 16];
                            scid_bytes[..8].copy_from_slice(&next_scid.to_be_bytes());
                            next_scid += 1;
                            let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                            MockConn {
                                quic: quiche::accept(&scid, None, doq_addr, peer, &mut qcfg).unwrap(),
                                reqs: std::collections::HashMap::new(),
                                replied: std::collections::HashSet::new(),
                                delayed_fin: None,
                            }
                        });
                        let _ = entry.quic.recv(&mut in_buf[..len], quiche::RecvInfo { from: peer, to: doq_addr });
                        if entry.quic.is_established() {
                            let readable: Vec<u64> = entry.quic.readable().collect();
                            for sid in readable {
                                if entry.replied.contains(&sid) {
                                    continue;
                                }
                                let req = entry.reqs.entry(sid).or_default();
                                while let Ok((n, _fin)) = entry.quic.stream_recv(sid, &mut stream_buf) {
                                    req.extend_from_slice(&stream_buf[..n]);
                                    if req.len() >= 2 {
                                        let qlen = usize::from(u16::from_be_bytes([req[0], req[1]]));
                                        if req.len() >= 2 + qlen {
                                            let resp = mock_dns_answer(&req[2..2 + qlen], v4, v6, false);
                                            let mut framed = (resp.len() as u16).to_be_bytes().to_vec();
                                            framed.extend_from_slice(&resp);
                                            match sid {
                                                0 => {
                                                    // Two concatenated responses.
                                                    let mut double = framed.clone();
                                                    double.extend_from_slice(&framed);
                                                    let _ = entry.quic.stream_send(sid, &double, true);
                                                }
                                                4 => {
                                                    // Valid response plus 1 trailing byte.
                                                    framed.push(0x99);
                                                    let _ = entry.quic.stream_send(sid, &framed, true);
                                                }
                                                8 => {
                                                    // Body first (fin=false), empty FIN delayed by 30ms.
                                                    let _ = entry.quic.stream_send(sid, &framed, false);
                                                    entry.delayed_fin = Some((sid, Instant::now() + Duration::from_millis(30)));
                                                }
                                                _ => {
                                                    let _ = entry.quic.stream_send(sid, &framed, true);
                                                }
                                            }
                                            entry.replied.insert(sid);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        while let Ok((n, to_info)) = entry.quic.send(&mut out_buf) {
                            let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                        }
                        if entry.quic.is_closed() {
                            conns.remove(&peer);
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        let now = Instant::now();
                        for entry in conns.values_mut() {
                            if let Some((sid, at)) = entry.delayed_fin
                                && now >= at
                            {
                                let _ = entry.quic.stream_send(sid, &[], true);
                                entry.delayed_fin = None;
                            }
                            entry.quic.on_timeout();
                            while let Ok((n, to_info)) = entry.quic.send(&mut out_buf) {
                                let _ = doq_socket.send_to(&out_buf[..n], to_info.to).await;
                            }
                        }
                        conns.retain(|_, entry| !entry.quic.is_closed());
                    }
                }
            }
        });

        let doq_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 3,
            cache_max_entries: 0,
            use_hosts_file: false,
            ca_cert_path: Some(ca_path),
            upstreams: vec![format!("quic://{doq_addr}#dns.example.test")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&doq_dns).unwrap().connection();
        let expected = vec![SocketAddr::new(IpAddr::V4(v4), 443)];

        assert!(
            resolver
                .lookup("multi.example.test".into(), 443)
                .await
                .is_err(),
            "multi-response DoQ stream must be rejected"
        );
        assert!(
            resolver
                .lookup("trailing.example.test".into(), 443)
                .await
                .is_err(),
            "DoQ response with trailing byte must be rejected"
        );
        assert_eq!(
            resolver
                .lookup("delayed-fin.example.test".into(), 443)
                .await
                .unwrap(),
            expected,
            "DoQ response with delayed empty FIN must succeed"
        );
        assert_eq!(
            resolver
                .lookup("healthy.example.test".into(), 443)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            handshakes.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "stream-level framing errors must not tear down the multiplexed DoQ connection"
        );
        doq_task.abort();
    }

    #[tokio::test]
    async fn tcp_truncated_response_fails_over_to_backup_upstream() {
        let v4 = Ipv4Addr::new(198, 51, 100, 77);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77);
        let (_, tc_tcp_addr, udp_dummy, tc_tcp_task) =
            spawn_mock_udp_and_tcp_dns(v4, v6, false).await;
        udp_dummy.abort();
        tc_tcp_task.abort();

        let bad_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_tcp.local_addr().unwrap();
        let bad_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = bad_tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let resp = mock_dns_answer(&q, v4, v6, true);
                        let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = stream.write_all(&resp).await;
                    }
                });
            }
        });

        let (_udp, good_addr, good_udp_task, good_tcp_task) =
            spawn_mock_udp_and_tcp_dns(v4, v6, false).await;
        good_udp_task.abort();
        let _ = tc_tcp_addr;

        // First TCP upstream returns TC=1; backup TCP upstream returns full answer.
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 2,
            use_hosts_file: false,
            upstreams: vec![format!("tcp://{bad_addr}"), format!("tcp://{good_addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
        let addrs = resolver
            .lookup("truncated.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(v4), 443)]);

        // If every TCP upstream returns TC=1, lookup fails with InvalidData.
        let only_bad = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 2,
            use_hosts_file: false,
            upstreams: vec![format!("tcp://{bad_addr}")],
            ..DnsSection::default()
        };
        let bad_resolver = ResolverBudget::from_config(&only_bad).unwrap().connection();
        let err = bad_resolver
            .lookup("truncated.example.test".into(), 443)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        bad_task.abort();
        good_tcp_task.abort();
    }

    #[tokio::test]
    async fn hosts_unspecified_blocks_bypass_network_dns_and_fail_policy_closed() {
        let v4 = Ipv4Addr::new(192, 0, 2, 55);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55);
        let (udp_addr, _tcp_addr, udp_task, tcp_task) =
            spawn_mock_udp_and_tcp_dns(v4, v6, false).await;

        let hosts = system_files::parse_hosts_file(
            "0.0.0.0 blocked4.test\n:: blocked6.test\n0.0.0.0 mixed.test\n192.0.2.10 mixed.test\n",
        );
        let policy =
            crate::policy::TargetPolicy::new(&["0.0.0.0/0".into(), "::/0".into()], &[]).unwrap();

        for strategy in [
            DnsIpStrategy::Ipv4Only,
            DnsIpStrategy::Ipv6Only,
            DnsIpStrategy::Ipv4First,
            DnsIpStrategy::Ipv6First,
        ] {
            let resolver = TargetResolver {
                global: Arc::new(Semaphore::new(4)),
                local: Arc::new(Semaphore::new(MAX_LOOKUPS_PER_CONNECTION)),
                engine: Arc::new(ResolverEngine::Async {
                    ip_strategy: strategy,
                    query_timeout: Duration::from_secs(1),
                    use_hosts_file: true,
                    hosts: hosts.clone(),
                    search: Vec::new(),
                    ndots: 1,
                    custom_upstreams: true,
                    upstreams: vec![UpstreamTransport::Udp(udp_addr)],
                    cache: None,
                }),
            };

            for host in ["blocked4.test", "blocked6.test", "mixed.test"] {
                let resolved = resolver.lookup(host.to_string(), 443).await.unwrap();
                assert!(
                    resolved
                        .iter()
                        .any(|addr| addr.ip().to_canonical().is_unspecified()),
                    "missing unspecified sentinel for {host} under {strategy:?}"
                );
                let failure = crate::tunnel::target::resolve_allowed(
                    host,
                    443,
                    &policy,
                    tokio::time::Instant::now() + Duration::from_secs(2),
                    &resolver,
                )
                .await
                .unwrap_err();
                assert_eq!(
                    failure.status, 403,
                    "expected 403 for {host} under {strategy:?}"
                );
            }
        }

        udp_task.abort();
        tcp_task.abort();
    }

    #[tokio::test]
    async fn async_timeout_and_failure_release_both_permit_slots() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let timeout_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 1,
            max_concurrent_lookups: 1,
            use_hosts_file: false,
            upstreams: vec![format!("udp://{}", silent.local_addr().unwrap())],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&timeout_dns).unwrap();
        let resolver = budget.connection();
        let err = resolver
            .lookup("silent.example.test".into(), 443)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(budget.global.available_permits(), 1);
        assert_eq!(
            resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION
        );

        let unreachable_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let fail_dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 2,
            max_concurrent_lookups: 1,
            use_hosts_file: false,
            upstreams: vec![format!("tcp://{unreachable_port}")],
            ..DnsSection::default()
        };
        let fail_budget = ResolverBudget::from_config(&fail_dns).unwrap();
        let fail_resolver = fail_budget.connection();
        assert!(
            fail_resolver
                .lookup("closed.example.test".into(), 443)
                .await
                .is_err()
        );
        assert_eq!(fail_budget.global.available_permits(), 1);
        assert_eq!(
            fail_resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION
        );
    }

    #[test]
    fn async_lookup_future_stays_compact() {
        let resolver = ResolverBudget::default().connection();
        let fut = resolver.lookup("example.test".into(), 443);
        let size = std::mem::size_of_val(&fut);
        assert!(
            size < 4096,
            "TargetResolver::lookup future grew unexpectedly large: {size} bytes"
        );
    }

    fn mock_oversized_aaaa_answer(query: &[u8], v4: Ipv4Addr, aaaa_count: usize) -> Vec<u8> {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            let len = usize::from(query[pos]);
            pos += 1 + len;
        }
        pos += 1;
        let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
        let question_slice = &query[12..pos + 4];

        let mut resp = Vec::new();
        resp.extend_from_slice(&id.to_be_bytes());
        resp.extend_from_slice(&0x8180_u16.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        let ancount = if qtype == 1 {
            1_u16
        } else if qtype == 28 {
            u16::try_from(aaaa_count).unwrap()
        } else {
            0_u16
        };
        resp.extend_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(question_slice);

        if qtype == 1 {
            resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
            resp.extend_from_slice(&1_u16.to_be_bytes());
            resp.extend_from_slice(&1_u16.to_be_bytes());
            resp.extend_from_slice(&60_u32.to_be_bytes());
            resp.extend_from_slice(&4_u16.to_be_bytes());
            resp.extend_from_slice(&v4.octets());
        } else if qtype == 28 {
            for idx in 0..aaaa_count {
                let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, (idx as u16) + 1);
                resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
                resp.extend_from_slice(&28_u16.to_be_bytes());
                resp.extend_from_slice(&1_u16.to_be_bytes());
                resp.extend_from_slice(&60_u32.to_be_bytes());
                resp.extend_from_slice(&16_u16.to_be_bytes());
                resp.extend_from_slice(&ip.octets());
            }
        }
        resp
    }

    #[tokio::test]
    async fn dual_stack_rejects_oversized_sibling_snapshot() {
        let v4 = Ipv4Addr::new(198, 51, 100, 33);
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let resp = mock_oversized_aaaa_answer(&q, v4, 65);
                        let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = stream.write_all(&resp).await;
                    }
                });
            }
        });

        for strategy in [DnsIpStrategy::Ipv4First, DnsIpStrategy::Ipv6First] {
            let dns = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: strategy,
                query_timeout_secs: 2,
                use_hosts_file: false,
                upstreams: vec![format!("tcp://{tcp_addr}")],
                ..DnsSection::default()
            };
            let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
            let err = resolver
                .lookup("oversized-aaaa.example.test".into(), 443)
                .await
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidData,
                "expected fail-closed snapshot error under {strategy:?}"
            );
        }

        tcp_task.abort();
    }

    #[tokio::test]
    async fn dual_stack_rejects_unrecovered_truncated_sibling() {
        let v4 = Ipv4Addr::new(198, 51, 100, 44);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x44);
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0_u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let mut pos = 12usize;
                        while pos < q.len() && q[pos] != 0 {
                            pos += 1 + usize::from(q[pos]);
                        }
                        let qtype = u16::from_be_bytes([q[pos + 1], q[pos + 2]]);
                        // Valid A record alongside unrecovered TC=1 AAAA response.
                        let resp = mock_dns_answer(&q, v4, v6, qtype == 28);
                        let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = stream.write_all(&resp).await;
                    }
                });
            }
        });

        for strategy in [DnsIpStrategy::Ipv4First, DnsIpStrategy::Ipv6First] {
            let dns = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: strategy,
                query_timeout_secs: 2,
                use_hosts_file: false,
                upstreams: vec![format!("tcp://{tcp_addr}")],
                ..DnsSection::default()
            };
            let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
            let err = resolver
                .lookup("truncated-aaaa.example.test".into(), 443)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }

        tcp_task.abort();
    }

    #[tokio::test]
    async fn async_cancel_during_global_wait_and_blocking_timeout_permit_lifecycle() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 10,
            max_concurrent_lookups: 1,
            use_hosts_file: false,
            upstreams: vec![format!("udp://{}", silent.local_addr().unwrap())],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&dns).unwrap();
        let holder = budget.connection();
        let waiter = budget.connection();

        // First connection consumes the sole global slot.
        let holder_task = tokio::spawn({
            let resolver = holder.clone();
            async move { resolver.lookup("holder.example.test".into(), 443).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(budget.global.available_permits(), 0);

        // Second connection acquires its local slot then blocks on global capacity;
        // cancelling it must release its local slot cleanly without affecting holder.
        let waiter_task = tokio::spawn({
            let resolver = waiter.clone();
            async move { resolver.lookup("waiter.example.test".into(), 443).await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            waiter.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION - 1
        );
        waiter_task.abort();
        assert!(waiter_task.await.unwrap_err().is_cancelled());
        assert_eq!(waiter.local.available_permits(), MAX_LOOKUPS_PER_CONNECTION);
        assert_eq!(budget.global.available_permits(), 0);

        holder_task.abort();
        assert!(holder_task.await.unwrap_err().is_cancelled());
        assert_eq!(budget.global.available_permits(), 1);
        assert_eq!(holder.local.available_permits(), MAX_LOOKUPS_PER_CONNECTION);

        // Blocking system mode: timing out the caller keeps both permits held
        // until the uninterruptible blocking closure returns, then releases both.
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocking_dns = DnsSection {
            mode: DnsMode::System,
            max_concurrent_lookups: 1,
            ..DnsSection::default()
        };
        let blocking_budget = ResolverBudget::from_config(&blocking_dns).unwrap();
        let blocking_resolver = blocking_budget.connection();
        let timed = tokio::spawn({
            let resolver = blocking_resolver.clone();
            async move {
                tokio::time::timeout(
                    Duration::from_millis(40),
                    resolver.run(move || {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv_timeout(Duration::from_secs(5));
                        Ok(Vec::new())
                    }),
                )
                .await
            }
        });
        entered_rx.await.unwrap();
        assert!(
            timed.await.unwrap().is_err(),
            "blocking lookup should time out first"
        );
        assert_eq!(blocking_budget.global.available_permits(), 0);
        assert_eq!(
            blocking_resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION - 1
        );
        release_tx.send(()).unwrap();
        for _ in 0..50 {
            if blocking_budget.global.available_permits() == 1
                && blocking_resolver.local.available_permits() == MAX_LOOKUPS_PER_CONNECTION
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(blocking_budget.global.available_permits(), 1);
        assert_eq!(
            blocking_resolver.local.available_permits(),
            MAX_LOOKUPS_PER_CONNECTION
        );
    }

    #[tokio::test]
    async fn dual_stack_rejects_udp_truncated_when_tcp_fallback_fails_or_times_out() {
        let v4 = Ipv4Addr::new(198, 51, 100, 88);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x88);

        for stall_tcp in [false, true] {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            let tcp = TcpListener::bind(addr).await.unwrap();

            // UDP returns a full A record but sets TC=1 on AAAA.
            let udp_task = tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                while let Ok((len, peer)) = udp.recv_from(&mut buf).await {
                    let mut pos = 12usize;
                    while pos < len && buf[pos] != 0 {
                        pos += 1 + usize::from(buf[pos]);
                    }
                    let qtype = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
                    let resp = mock_dns_answer(&buf[..len], v4, v6, qtype == 28);
                    let _ = udp.send_to(&resp, peer).await;
                }
            });
            // Same-endpoint TCP either disconnects immediately (EOF) or stalls past timeout.
            let tcp_task = tokio::spawn(async move {
                while let Ok((stream, _)) = tcp.accept().await {
                    if stall_tcp {
                        tokio::spawn(async move {
                            let _hold = stream;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        });
                    }
                }
            });

            for strategy in [DnsIpStrategy::Ipv4First, DnsIpStrategy::Ipv6First] {
                let dns = DnsSection {
                    mode: DnsMode::Async,
                    ip_strategy: strategy,
                    query_timeout_secs: 1,
                    use_hosts_file: false,
                    upstreams: vec![format!("udp://{addr}")],
                    ..DnsSection::default()
                };
                let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
                let err = resolver
                    .lookup("udp-tc-fallback.example.test".into(), 443)
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.kind(),
                    ErrorKind::InvalidData,
                    "stall_tcp={stall_tcp} {strategy:?} must fail closed instead of returning partial v4"
                );
            }

            // Adding a complete backup upstream after the broken UDP/TCP endpoint still recovers.
            let (_good_udp, backup_tcp_addr, good_udp_task, backup_tcp_task) =
                spawn_mock_udp_and_tcp_dns(v4, v6, false).await;
            good_udp_task.abort();
            let recovery_dns = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: DnsIpStrategy::Ipv4First,
                query_timeout_secs: 1,
                use_hosts_file: false,
                upstreams: vec![format!("udp://{addr}"), format!("tcp://{backup_tcp_addr}")],
                ..DnsSection::default()
            };
            let addrs = ResolverBudget::from_config(&recovery_dns)
                .unwrap()
                .connection()
                .lookup("udp-tc-recovery.example.test".into(), 443)
                .await
                .unwrap();
            assert_eq!(
                addrs,
                vec![
                    SocketAddr::new(IpAddr::V4(v4), 443),
                    SocketAddr::new(IpAddr::V6(v6), 443),
                ]
            );

            backup_tcp_task.abort();
            udp_task.abort();
            tcp_task.abort();
        }
    }

    #[tokio::test]
    async fn system_mode_preserves_ipv6_scope_id() {
        let ll_scope1 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            443,
            0x12,
            1,
        ));
        let ll_scope2 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            443,
            0x34,
            2,
        ));
        let v4 = SocketAddr::V4("192.0.2.10:443".parse().unwrap());
        let unspec_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            443,
            0,
            3,
        ));
        let input = vec![ll_scope1, ll_scope1, v4, ll_scope2, unspec_v6];

        assert_eq!(
            apply_socket_addr_strategy_preserving_unspecified(&input, DnsIpStrategy::Ipv6First),
            vec![ll_scope1, ll_scope2, unspec_v6, v4]
        );
        assert_eq!(
            apply_socket_addr_strategy_preserving_unspecified(&input, DnsIpStrategy::Ipv4First),
            vec![v4, ll_scope1, ll_scope2, unspec_v6]
        );
        assert_eq!(
            apply_socket_addr_strategy_preserving_unspecified(&input, DnsIpStrategy::Ipv6Only),
            vec![ll_scope1, ll_scope2, unspec_v6]
        );
        assert_eq!(
            apply_socket_addr_strategy_preserving_unspecified(&input, DnsIpStrategy::Ipv4Only),
            vec![v4, unspec_v6]
        );

        // Verify system blocking runner propagates scoped SocketAddr values untouched.
        let resolver = TargetResolver {
            global: Arc::new(Semaphore::new(2)),
            local: Arc::new(Semaphore::new(2)),
            engine: test_system_engine(DnsIpStrategy::Ipv6First),
        };
        let returned = resolver.run(move || Ok(vec![ll_scope1, v4])).await.unwrap();
        let ordered =
            apply_socket_addr_strategy_preserving_unspecified(&returned, DnsIpStrategy::Ipv6First);
        assert_eq!(ordered, vec![ll_scope1, v4]);
        assert!(matches!(ordered[0], SocketAddr::V6(v6) if v6.scope_id() == 1));
    }

    fn build_custom_dns_response(
        query: &[u8],
        rcode: u8,
        truncated: bool,
        answers: &[(u16, u32, &[u8])],
        authority_soa: Option<(u32, u32)>,
    ) -> Vec<u8> {
        let mut pos = 12usize;
        while pos < query.len() && query[pos] != 0 {
            pos += 1 + usize::from(query[pos]);
        }
        let question_end = pos + 5;
        let flags = 0x8180_u16 | if truncated { 0x0200 } else { 0 } | u16::from(rcode);
        let nscount = u16::from(authority_soa.is_some());
        let mut resp = Vec::new();
        resp.extend_from_slice(&query[0..2]);
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1_u16.to_be_bytes());
        resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        resp.extend_from_slice(&nscount.to_be_bytes());
        resp.extend_from_slice(&0_u16.to_be_bytes());
        resp.extend_from_slice(&query[12..question_end]);
        for &(rtype, ttl, rdata) in answers {
            resp.extend_from_slice(&0xC00C_u16.to_be_bytes());
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&1_u16.to_be_bytes());
            resp.extend_from_slice(&ttl.to_be_bytes());
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(rdata);
        }
        if let Some((rr_ttl, minimum)) = authority_soa {
            resp.push(0); // owner "."
            resp.extend_from_slice(&6_u16.to_be_bytes()); // SOA
            resp.extend_from_slice(&1_u16.to_be_bytes()); // IN
            resp.extend_from_slice(&rr_ttl.to_be_bytes());
            resp.extend_from_slice(&22_u16.to_be_bytes()); // rdlen
            resp.extend_from_slice(&[0, 0]); // mname ".", rname "."
            for value in [1_u32, 3600, 600, 86400, minimum] {
                resp.extend_from_slice(&value.to_be_bytes());
            }
        }
        resp
    }

    async fn spawn_counting_udp_dns<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>)
    where
        F: Fn(&[u8], usize) -> Vec<u8> + Send + Sync + 'static,
    {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                let resp = handler(&buf[..len], n);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        (addr, count, task)
    }

    #[tokio::test]
    async fn positive_cache_hits_and_expires_at_clamped_ttl() {
        let v4 = Ipv4Addr::new(198, 51, 100, 10);
        let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
            build_custom_dns_response(q, 0, false, &[(1, 60, &v4.octets())], None)
        })
        .await;
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 2,
            use_hosts_file: false,
            cache_max_entries: 16,
            cache_max_ttl_secs: 10,
            cache_negative_ttl_secs: 5,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&dns).unwrap().connection();

        let first = resolver
            .lookup("cached.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(first, vec![SocketAddr::new(IpAddr::V4(v4), 443)]);
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // Cache serves subsequent lookups without hitting upstream.
        let second = resolver
            .lookup("cached.example.test".into(), 8443)
            .await
            .unwrap();
        assert_eq!(second, vec![SocketAddr::new(IpAddr::V4(v4), 8443)]);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        task.abort();

        // Exact clamping boundary check: wire TTL 60s clamped to cache_max_ttl_secs 10s.
        let now = tokio::time::Instant::now();
        let cache = SharedDnsCache::new(16, 10, 5, 64);
        cache.insert_positive(
            "cached.example.test".into(),
            RecordType::A,
            Arc::from(vec![IpAddr::V4(v4)]),
            Some(60),
            now,
        );
        assert!(
            cache
                .get(
                    "cached.example.test",
                    RecordType::A,
                    now + Duration::from_secs(9)
                )
                .is_some()
        );
        assert!(
            cache
                .get(
                    "cached.example.test",
                    RecordType::A,
                    now + Duration::from_secs(10)
                )
                .is_none()
        );
    }

    #[tokio::test]
    async fn zero_ttl_positive_and_negative_answers_bypass_cache() {
        let v4 = Ipv4Addr::new(198, 51, 100, 11);
        let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
            let mut pos = 12usize;
            while pos < q.len() && q[pos] != 0 {
                pos += 1 + usize::from(q[pos]);
            }
            let name = String::from_utf8_lossy(&q[12..pos]).into_owned();
            if name.contains("nxzero") {
                build_custom_dns_response(q, 3, false, &[], Some((120, 0)))
            } else {
                build_custom_dns_response(q, 0, false, &[(1, 0, &v4.octets())], None)
            }
        })
        .await;
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            cache_max_entries: 16,
            cache_max_ttl_secs: 60,
            cache_negative_ttl_secs: 30,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&dns).unwrap().connection();

        let _ = resolver
            .lookup("zero.example.test".into(), 443)
            .await
            .unwrap();
        let _ = resolver
            .lookup("zero.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);

        let err1 = resolver
            .lookup("nxzero.example.test".into(), 443)
            .await
            .unwrap_err();
        let err2 = resolver
            .lookup("nxzero.example.test".into(), 443)
            .await
            .unwrap_err();
        assert_eq!(err1.kind(), ErrorKind::NotFound);
        assert_eq!(err2.kind(), ErrorKind::NotFound);
        assert_eq!(count.load(Ordering::SeqCst), 4);
        task.abort();
    }

    #[tokio::test]
    async fn negative_cache_covers_nxdomain_and_nodata_and_respects_disable() {
        let (addr, count, task) = spawn_counting_udp_dns(|q, _| {
            let mut pos = 12usize;
            while pos < q.len() && q[pos] != 0 {
                pos += 1 + usize::from(q[pos]);
            }
            let name = String::from_utf8_lossy(&q[12..pos]).into_owned();
            if name.contains("nodata") {
                build_custom_dns_response(q, 0, false, &[], Some((25, 12)))
            } else {
                build_custom_dns_response(q, 3, false, &[], Some((25, 12)))
            }
        })
        .await;
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            cache_max_entries: 16,
            cache_max_ttl_secs: 300,
            cache_negative_ttl_secs: 30,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&dns).unwrap().connection();

        assert_eq!(
            resolver
                .lookup("missing.example.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            resolver
                .lookup("nodata.example.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // Repeat lookups hit the negative cache without querying upstream again.
        assert_eq!(
            resolver
                .lookup("missing.example.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            resolver
                .lookup("nodata.example.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // Disabling negative cache forces upstream query every time.
        let no_neg = DnsSection {
            cache_negative_ttl_secs: 0,
            ..dns
        };
        let no_neg_resolver = ResolverBudget::from_config(&no_neg).unwrap().connection();
        let before = count.load(Ordering::SeqCst);
        let _ = no_neg_resolver
            .lookup("missing.example.test".into(), 443)
            .await;
        let _ = no_neg_resolver
            .lookup("missing.example.test".into(), 443)
            .await;
        assert_eq!(count.load(Ordering::SeqCst) - before, 2);
        task.abort();

        // Exact negative-TTL expiry boundary check: min(SOA=12, cap=30) = 12s.
        let now = tokio::time::Instant::now();
        let cache = SharedDnsCache::new(16, 300, 30, 64);
        cache.insert_negative("missing.example.test".into(), RecordType::A, Some(12), now);
        assert_eq!(
            cache.get(
                "missing.example.test",
                RecordType::A,
                now + Duration::from_secs(11)
            ),
            Some(CacheValue::Negative)
        );
        assert_eq!(
            cache.get(
                "missing.example.test",
                RecordType::A,
                now + Duration::from_secs(12)
            ),
            None
        );
    }

    #[tokio::test]
    async fn errors_and_incomplete_snapshots_are_never_cached() {
        let v4 = Ipv4Addr::new(198, 51, 100, 12);
        let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
            let mut pos = 12usize;
            while pos < q.len() && q[pos] != 0 {
                pos += 1 + usize::from(q[pos]);
            }
            let qtype = u16::from_be_bytes([q[pos + 1], q[pos + 2]]);
            let name = String::from_utf8_lossy(&q[12..pos]).into_owned();
            if name.contains("servfail") {
                build_custom_dns_response(q, 2, false, &[], None)
            } else if qtype == 1 {
                build_custom_dns_response(q, 0, false, &[(1, 60, &v4.octets())], None)
            } else {
                build_custom_dns_response(q, 0, true, &[], None)
            }
        })
        .await;
        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4First,
            use_hosts_file: false,
            cache_max_entries: 16,
            cache_max_ttl_secs: 60,
            cache_negative_ttl_secs: 30,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&dns).unwrap().connection();

        assert!(
            resolver
                .lookup("servfail.example.test".into(), 443)
                .await
                .is_err()
        );
        let first_count = count.load(Ordering::SeqCst);
        assert!(
            resolver
                .lookup("servfail.example.test".into(), 443)
                .await
                .is_err()
        );
        assert_eq!(count.load(Ordering::SeqCst), first_count * 2);

        // First lookup caches A, fails closed on truncated AAAA; second lookup must
        // reuse cached A and still re-query AAAA and fail closed.
        let before = count.load(Ordering::SeqCst);
        let err1 = resolver
            .lookup("partial.example.test".into(), 443)
            .await
            .unwrap_err();
        assert_eq!(err1.kind(), ErrorKind::InvalidData);
        let after_first = count.load(Ordering::SeqCst);
        assert_eq!(after_first - before, 2);

        let err2 = resolver
            .lookup("partial.example.test".into(), 443)
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::InvalidData);
        assert_eq!(count.load(Ordering::SeqCst) - after_first, 1);
        task.abort();
    }

    #[tokio::test]
    async fn cache_disabled_and_lru_eviction_honor_bounds() {
        let now = tokio::time::Instant::now();
        let cache = SharedDnsCache::new(2, 60, 30, 64);
        let ip = |last| Arc::from(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))]);
        cache.insert_positive("a.test".into(), RecordType::A, ip(1), Some(60), now);
        cache.insert_positive("b.test".into(), RecordType::A, ip(2), Some(60), now);
        // Touch a.test so b.test becomes the LRU eviction victim.
        assert!(cache.get("a.test", RecordType::A, now).is_some());
        cache.insert_positive("c.test".into(), RecordType::A, ip(3), Some(60), now);
        assert_eq!(cache.len(), 2);
        assert!(cache.get("a.test", RecordType::A, now).is_some());
        assert!(cache.get("c.test", RecordType::A, now).is_some());
        assert!(cache.get("b.test", RecordType::A, now).is_none());

        let v4 = Ipv4Addr::new(198, 51, 100, 19);
        let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
            build_custom_dns_response(q, 0, false, &[(1, 60, &v4.octets())], None)
        })
        .await;
        let disabled = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            cache_max_entries: 0,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&disabled).unwrap().connection();
        let _ = resolver
            .lookup("nocache.example.test".into(), 443)
            .await
            .unwrap();
        let _ = resolver
            .lookup("nocache.example.test".into(), 443)
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        task.abort();
    }

    #[tokio::test]
    async fn in_flight_coalescing_handles_leader_cancel_and_warm_cache_bypasses_permits() {
        let v4 = Ipv4Addr::new(198, 51, 100, 21);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let queries_bg = Arc::clone(&queries);
        let dns_task = tokio::spawn(async move {
            let mut first_seen_tx = Some(first_seen_tx);
            let mut release_rx = Some(release_rx);
            let mut buf = [0_u8; 4096];
            while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                let n = queries_bg.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    if let Some(tx) = first_seen_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.take() {
                        let _ = rx.await;
                    }
                    continue;
                }
                let resp = build_custom_dns_response(
                    &buf[..len],
                    0,
                    false,
                    &[(1, 60, &v4.octets())],
                    None,
                );
                let _ = sock.send_to(&resp, peer).await;
            }
        });

        let dns = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            query_timeout_secs: 5,
            max_concurrent_lookups: 4,
            use_hosts_file: false,
            cache_max_entries: 16,
            cache_max_ttl_secs: 60,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&dns).unwrap();
        let r1 = budget.connection();
        let r2 = budget.connection();
        let r3 = budget.connection();

        let leader =
            tokio::spawn(async move { r1.lookup("coalesce.example.test".into(), 443).await });
        first_seen_rx.await.unwrap();
        let f1 = tokio::spawn(async move { r2.lookup("coalesce.example.test".into(), 443).await });
        let f2 = tokio::spawn(async move { r3.lookup("coalesce.example.test".into(), 443).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(queries.load(Ordering::SeqCst), 1);

        // Cancel leader: followers must re-elect a leader, resolve, and leak zero permits.
        leader.abort();
        let _ = release_tx.send(());
        assert_eq!(
            f1.await.unwrap().unwrap(),
            vec![SocketAddr::new(IpAddr::V4(v4), 443)]
        );
        assert_eq!(
            f2.await.unwrap().unwrap(),
            vec![SocketAddr::new(IpAddr::V4(v4), 443)]
        );
        assert_eq!(budget.global.available_permits(), 4);
        if let ResolverEngine::Async {
            cache: Some(cache), ..
        } = budget.engine.as_ref()
        {
            assert_eq!(cache.in_flight_len(), 0);
        }

        // Warm cache hit succeeds even when every global upstream permit is occupied.
        let _occupied = budget.global.acquire_many(4).await.unwrap();
        let hit = tokio::time::timeout(
            Duration::from_millis(200),
            budget
                .connection()
                .lookup("coalesce.example.test".into(), 8443),
        )
        .await
        .expect("warm cache hit must not wait for saturated upstream permits")
        .unwrap();
        assert_eq!(hit, vec![SocketAddr::new(IpAddr::V4(v4), 8443)]);
        dns_task.abort();
    }

    #[tokio::test]
    async fn zero_ttl_response_invalidates_preexisting_cached_entry() {
        let now = tokio::time::Instant::now();
        let cache = SharedDnsCache::new(8, 60, 30, 64);
        let ip = Arc::from(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]);

        cache.insert_positive("flip.example.test".into(), RecordType::A, ip, Some(60), now);
        assert!(cache.get("flip.example.test", RecordType::A, now).is_some());

        // A subsequent zero-TTL positive response must invalidate the stale entry.
        cache.insert_positive(
            "flip.example.test".into(),
            RecordType::A,
            Arc::from(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 66))]),
            Some(0),
            now,
        );
        assert_eq!(cache.get("flip.example.test", RecordType::A, now), None);

        // Same contract for negative caching.
        cache.insert_negative("flip.example.test".into(), RecordType::A, Some(30), now);
        assert_eq!(
            cache.get("flip.example.test", RecordType::A, now),
            Some(CacheValue::Negative)
        );
        cache.insert_negative("flip.example.test".into(), RecordType::A, Some(0), now);
        assert_eq!(cache.get("flip.example.test", RecordType::A, now), None);
    }

    #[tokio::test]
    async fn in_flight_waiter_never_loses_wakeup_across_rapid_completions() {
        let cache = Arc::new(SharedDnsCache::new(16, 60, 30, 64));
        let now = tokio::time::Instant::now();
        for i in 0..64u32 {
            let name = format!("race-{i}.example.test");
            let LookupDecision::Leader(leader) = cache.lookup_or_join(&name, RecordType::A, now)
            else {
                panic!("first caller must be leader");
            };
            let LookupDecision::Follower(waiter) = cache.lookup_or_join(&name, RecordType::A, now)
            else {
                panic!("second caller must be follower");
            };
            let addrs: Arc<[IpAddr]> = Arc::from(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
            let f_task = tokio::spawn(async move { waiter.wait().await });
            let l_task = tokio::spawn(async move {
                leader.complete_positive(addrs, Some(0), now);
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                l_task.await.unwrap();
                let outcome = f_task.await.unwrap();
                assert!(matches!(outcome, InFlightOutcome::Addresses(_)));
            })
            .await
            .expect("watch waiter must never lose wakeup");
        }
        assert_eq!(cache.in_flight_len(), 0);
    }

    #[test]
    fn doh_age_parsing_and_clamping_order_follow_rfc8484() {
        use self::cache_core::{
            HttpAge, apply_http_age_to_ttl, effective_negative_ttl_secs,
            effective_positive_ttl_secs, merge_http_age_header, parse_http_age_value,
        };

        assert_eq!(parse_http_age_value("0"), HttpAge::Seconds(0));
        assert_eq!(parse_http_age_value(" 250\t"), HttpAge::Seconds(250));
        assert_eq!(
            parse_http_age_value("4294967295"),
            HttpAge::Seconds(u32::MAX)
        );
        for invalid in [
            "",
            "   ",
            "abc",
            "-1",
            "+1",
            "10 20",
            "10, 20",
            "4294967296",
        ] {
            assert_eq!(
                parse_http_age_value(invalid),
                HttpAge::Invalid,
                "invalid={invalid:?}"
            );
        }
        assert_eq!(
            merge_http_age_header(Some(HttpAge::Seconds(1)), Some("2")),
            Some(HttpAge::Invalid)
        );
        assert_eq!(merge_http_age_header(None, None), Some(HttpAge::Invalid));

        // RFC 8484 §5.1 ordering: subtract Age before clamping to local max TTL.
        let remaining = apply_http_age_to_ttl(Some(600), HttpAge::Seconds(250));
        assert_eq!(remaining, Some(350));
        assert_eq!(effective_positive_ttl_secs(remaining, 300), Some(300));
        assert_eq!(effective_negative_ttl_secs(remaining, 300), Some(300));

        // Age == TTL or Age > TTL must bypass caching for both positive and negative responses.
        for age in [60_u32, 120_u32] {
            let rem = apply_http_age_to_ttl(Some(60), HttpAge::Seconds(age));
            assert_eq!(rem, Some(0));
            assert_eq!(effective_positive_ttl_secs(rem, 300), None);
            assert_eq!(effective_negative_ttl_secs(rem, 300), None);
        }

        // Absent TTL or invalid Age always bypasses caching.
        assert_eq!(apply_http_age_to_ttl(None, HttpAge::Seconds(0)), None);
        assert_eq!(apply_http_age_to_ttl(Some(60), HttpAge::Invalid), None);
        assert_eq!(effective_negative_ttl_secs(None, 30), None);

        // RFC 2181 §8 high-bit TTL normalizes to 0 before Age subtraction.
        assert_eq!(
            apply_http_age_to_ttl(Some(0x8000_0001), HttpAge::Seconds(0)),
            Some(0)
        );
        assert_eq!(
            effective_positive_ttl_secs(
                apply_http_age_to_ttl(Some(0x8000_0001), HttpAge::Seconds(10)),
                300
            ),
            None
        );
        assert_eq!(
            effective_positive_ttl_secs(
                apply_http_age_to_ttl(Some(0x7fff_ffff), HttpAge::Seconds(10)),
                300
            ),
            Some(300)
        );
    }

    async fn spawn_doh_age_servers(
        dir: &std::path::Path,
        responses: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<Vec<u8>>>>>,
    ) -> (
        std::path::PathBuf,
        SocketAddr,
        SocketAddr,
        Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>,
        JoinHandle<()>,
        JoinHandle<()>,
    ) {
        let (ca_path, cert_path, key_path) =
            generate_ca_and_leaf(dir, "dns.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST));
        let counts = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        let build_payload =
            |q: &[u8], counts: &Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>| {
                let mut pos = 12usize;
                let mut name = String::new();
                while pos < q.len() && q[pos] != 0 {
                    let len = usize::from(q[pos]);
                    pos += 1;
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(&String::from_utf8_lossy(&q[pos..pos + len]));
                    pos += len;
                }
                let n = {
                    let mut map = counts.lock().unwrap();
                    let entry = map.entry(name.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                let ip = [192, 0, 2, (n.min(254)) as u8];
                let resp = if name.starts_with("neg-") {
                    build_custom_dns_response(q, 3, false, &[], Some((60, 60)))
                } else if name.starts_with("clamp-") {
                    build_custom_dns_response(q, 0, false, &[(1, 600, &ip)], None)
                } else {
                    build_custom_dns_response(q, 0, false, &[(1, 60, &ip)], None)
                };
                (name, resp)
            };

        // HTTP/2 DoH server
        let mut h2_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        h2_builder.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
        h2_builder.set_alpn_select_callback(|_, client| {
            boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        h2_builder.set_certificate_chain_file(&cert_path).unwrap();
        h2_builder
            .set_private_key_file(&key_path, boring::ssl::SslFiletype::PEM)
            .unwrap();
        let h2_acceptor = Arc::new(h2_builder.build());
        let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_counts = Arc::clone(&counts);
        let h2_ages = Arc::clone(&responses);
        let h2_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_listener.accept().await {
                let acceptor = Arc::clone(&h2_acceptor);
                let counts = Arc::clone(&h2_counts);
                let ages = Arc::clone(&h2_ages);
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let counts = Arc::clone(&counts);
                        let ages = Arc::clone(&ages);
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut q = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                q.extend_from_slice(&chunk);
                            }
                            let (name, resp) = build_payload(&q, &counts);
                            let mut builder = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/dns-message");
                            let headers = ages.lock().unwrap().get(&name).cloned();
                            if let Some(vals) = headers {
                                for v in vals {
                                    let hv = http::header::HeaderValue::from_bytes(&v).unwrap();
                                    builder = builder.header(http::header::AGE, hv);
                                }
                            }
                            let response = builder.body(()).unwrap();
                            if let Ok(mut send) = respond.send_response(response, false) {
                                let _ = send.send_data(Bytes::from(resp), true);
                            }
                        });
                    }
                });
            }
        });

        // HTTP/1.1 DoH server
        let mut h1_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        h1_builder.set_alpn_select_callback(|_, client| {
            boring::ssl::select_next_proto(b"\x08http/1.1", client)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
        h1_builder.set_certificate_chain_file(&cert_path).unwrap();
        h1_builder
            .set_private_key_file(&key_path, boring::ssl::SslFiletype::PEM)
            .unwrap();
        let h1_acceptor = Arc::new(h1_builder.build());
        let h1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();
        let h1_counts = Arc::clone(&counts);
        let h1_ages = Arc::clone(&responses);
        let h1_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = h1_listener.accept().await {
                let acceptor = Arc::clone(&h1_acceptor);
                let counts = Arc::clone(&h1_counts);
                let ages = Arc::clone(&h1_ages);
                tokio::spawn(async move {
                    let Ok(mut tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let mut req_buf = Vec::new();
                    let mut tmp = [0_u8; 4096];
                    loop {
                        let Ok(n) = tls.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&req_buf[..pos]).unwrap();
                            let clen = headers
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                })
                                .unwrap();
                            if req_buf.len() >= pos + 4 + clen {
                                let q = &req_buf[pos + 4..pos + 4 + clen];
                                let (name, resp) = build_payload(q, &counts);
                                let mut head = Vec::from(b"HTTP/1.1 200 OK\r\n".as_slice());
                                let hdrs = ages.lock().unwrap().get(&name).cloned();
                                if let Some(vals) = hdrs {
                                    for v in vals {
                                        head.extend_from_slice(b"Age: ");
                                        head.extend_from_slice(&v);
                                        head.extend_from_slice(b"\r\n");
                                    }
                                }
                                head.extend_from_slice(
                                    format!(
                                        "Content-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        resp.len()
                                    )
                                    .as_bytes(),
                                );
                                let _ = tls.write_all(&head).await;
                                let _ = tls.write_all(&resp).await;
                                let _ = tls.flush().await;
                                break;
                            }
                        }
                    }
                });
            }
        });

        (ca_path, h2_addr, h1_addr, counts, h2_task, h1_task)
    }

    #[tokio::test]
    async fn doh_h2_and_h1_subtract_http_age_for_positive_and_negative_cache() {
        let dir = ScratchDir::new("masque-doh-age");
        let mut age_map: std::collections::HashMap<String, Vec<Vec<u8>>> =
            std::collections::HashMap::new();
        for transport in ["h2", "h1"] {
            age_map.insert(format!("lt-{transport}.example.test"), vec![b"20".to_vec()]);
            age_map.insert(
                format!("clamp-{transport}.example.test"),
                vec![b"250".to_vec()],
            );
            age_map.insert(format!("eq-{transport}.example.test"), vec![b"60".to_vec()]);
            age_map.insert(
                format!("gt-{transport}.example.test"),
                vec![b"120".to_vec()],
            );
            age_map.insert(
                format!("bad-{transport}.example.test"),
                vec![b"invalid".to_vec()],
            );
            age_map.insert(
                format!("ovf-{transport}.example.test"),
                vec![b"4294967296".to_vec()],
            );
            age_map.insert(
                format!("dup-{transport}.example.test"),
                vec![b"1".to_vec(), b"2".to_vec()],
            );
            age_map.insert(
                format!("neg-lt-{transport}.example.test"),
                vec![b"20".to_vec()],
            );
            age_map.insert(
                format!("neg-eq-{transport}.example.test"),
                vec![b"60".to_vec()],
            );
            age_map.insert(
                format!("neg-gt-{transport}.example.test"),
                vec![b"120".to_vec()],
            );
        }
        let (ca_path, h2_addr, h1_addr, counts, h2_task, h1_task) =
            spawn_doh_age_servers(&dir.0, Arc::new(std::sync::Mutex::new(age_map))).await;

        for (label, addr) in [("h2", h2_addr), ("h1", h1_addr)] {
            let dns = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: DnsIpStrategy::Ipv4Only,
                query_timeout_secs: 3,
                use_hosts_file: false,
                cache_max_entries: 32,
                cache_max_ttl_secs: 300,
                cache_negative_ttl_secs: 300,
                ca_cert_path: Some(ca_path.clone()),
                upstreams: vec![format!("https://{addr}/dns-query#dns.example.test")],
                ..DnsSection::default()
            };
            let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
            let cache = match resolver.engine.as_ref() {
                ResolverEngine::Async {
                    cache: Some(cache), ..
                } => Arc::clone(cache),
                _ => unreachable!(),
            };

            // Absent Age and Age < TTL cache for both positive and valid-SOA negative responses.
            for host in [
                format!("absent-{label}.example.test"),
                format!("lt-{label}.example.test"),
            ] {
                let first = resolver.lookup(host.clone(), 443).await.unwrap();
                let second = resolver.lookup(host.clone(), 443).await.unwrap();
                assert_eq!(first, second, "{host}");
                assert_eq!(
                    counts.lock().unwrap().get(&host).copied(),
                    Some(1),
                    "{host}"
                );
            }
            for host in [
                format!("neg-absent-{label}.example.test"),
                format!("neg-lt-{label}.example.test"),
            ] {
                assert_eq!(
                    resolver.lookup(host.clone(), 443).await.unwrap_err().kind(),
                    ErrorKind::NotFound,
                    "{host}"
                );
                assert_eq!(
                    resolver.lookup(host.clone(), 443).await.unwrap_err().kind(),
                    ErrorKind::NotFound,
                    "{host}"
                );
                assert_eq!(
                    counts.lock().unwrap().get(&host).copied(),
                    Some(1),
                    "{host}"
                );
            }

            // TTL=600, Age=250, cap=300 => remaining TTL is 300s (not 50s).
            let clamp_host = format!("clamp-{label}.example.test");
            let before = tokio::time::Instant::now();
            resolver.lookup(clamp_host.clone(), 443).await.unwrap();
            let after = tokio::time::Instant::now();
            assert!(
                cache
                    .get(
                        &clamp_host,
                        RecordType::A,
                        before + Duration::from_secs(299)
                    )
                    .is_some(),
                "{clamp_host} must stay cached at +299s"
            );
            assert!(
                cache
                    .get(&clamp_host, RecordType::A, after + Duration::from_secs(300))
                    .is_none(),
                "{clamp_host} must expire by +300s"
            );

            // Age == TTL, Age > TTL, invalid, overflowing, and duplicate Age must never cache.
            for host in [
                format!("eq-{label}.example.test"),
                format!("gt-{label}.example.test"),
                format!("bad-{label}.example.test"),
                format!("ovf-{label}.example.test"),
                format!("dup-{label}.example.test"),
            ] {
                let first = resolver.lookup(host.clone(), 443).await.unwrap();
                let second = resolver.lookup(host.clone(), 443).await.unwrap();
                assert_eq!(
                    first[0].ip(),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                    "{host}"
                );
                assert_eq!(
                    second[0].ip(),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                    "{host}"
                );
                assert_eq!(
                    counts.lock().unwrap().get(&host).copied(),
                    Some(2),
                    "{host}"
                );
                assert!(
                    cache
                        .get(&host, RecordType::A, tokio::time::Instant::now())
                        .is_none(),
                    "{host} must not be cached"
                );
            }
            for host in [
                format!("neg-eq-{label}.example.test"),
                format!("neg-gt-{label}.example.test"),
            ] {
                assert_eq!(
                    resolver.lookup(host.clone(), 443).await.unwrap_err().kind(),
                    ErrorKind::NotFound,
                    "{host}"
                );
                assert_eq!(
                    resolver.lookup(host.clone(), 443).await.unwrap_err().kind(),
                    ErrorKind::NotFound,
                    "{host}"
                );
                assert_eq!(
                    counts.lock().unwrap().get(&host).copied(),
                    Some(2),
                    "{host}"
                );
            }
        }

        h2_task.abort();
        h1_task.abort();
    }

    async fn assert_requeries_and_recovers<F>(host: &str, first_response: F)
    where
        F: Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    {
        let (addr, count, task) = spawn_counting_udp_dns(move |q, n| {
            if n == 1 {
                first_response(q)
            } else {
                build_custom_dns_response(q, 0, false, &[(1, 60, &[192, 0, 2, n as u8])], None)
            }
        })
        .await;
        let cfg = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let budget = ResolverBudget::from_config(&cfg).unwrap();
        let _first = budget.connection().lookup(host.to_owned(), 443).await;
        let second = budget.connection().lookup(host.to_owned(), 443).await;
        task.abort();
        assert_eq!(count.load(Ordering::SeqCst), 2, "host={host}: {second:?}");
        assert_eq!(
            second.unwrap()[0].ip(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            "host={host}"
        );
    }

    #[tokio::test]
    async fn negative_cache_skips_nxdomain_without_soa_and_recovers() {
        assert_requeries_and_recovers("absent-soa.test", |q| {
            build_custom_dns_response(q, 3, false, &[], None)
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_skips_malformed_soa_and_recovers() {
        assert_requeries_and_recovers("malformed-soa.test", |q| {
            let mut resp = build_custom_dns_response(q, 3, false, &[], None);
            resp[9] = 1; // NSCOUNT = 1
            resp.extend_from_slice(&[0, 0, 6, 0, 1, 0, 0, 0, 60, 0, 5, 1, 2, 3, 4, 5]);
            resp
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_skips_ns_referral_without_soa_and_recovers() {
        assert_requeries_and_recovers("referral.test", |q| {
            let mut resp = build_custom_dns_response(q, 0, false, &[], None);
            resp[9] = 1; // NSCOUNT = 1
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5, 2, b'n', b's', 0xc0, 0x0c,
            ]);
            resp
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_skips_orphan_cname_without_soa_and_recovers() {
        assert_requeries_and_recovers("orphan-cname.test", |q| {
            build_custom_dns_response(q, 0, false, &[(5, 10, b"\x03alt\x04test\0")], None)
        })
        .await;
    }

    #[tokio::test]
    async fn positive_cache_treats_high_bit_rr_ttl_as_zero_and_recovers() {
        for raw_ttl in [0x8000_0000_u32, 0x8000_0001_u32, 0xffff_ffff_u32] {
            assert_requeries_and_recovers("highbit-rr.test", move |q| {
                build_custom_dns_response(q, 0, false, &[(1, raw_ttl, &[192, 0, 2, 1])], None)
            })
            .await;
        }

        // Valid maximum RFC 2181 TTL (0x7fff_ffff) still caches normally.
        let (addr, count, task) = spawn_counting_udp_dns(|q, n| {
            build_custom_dns_response(
                q,
                0,
                false,
                &[(1, 0x7fff_ffff, &[192, 0, 2, n as u8])],
                None,
            )
        })
        .await;
        let cfg = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            cache_max_ttl_secs: 300,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&cfg).unwrap().connection();
        let first = resolver.lookup("max-valid.test".into(), 443).await.unwrap();
        let second = resolver.lookup("max-valid.test".into(), 443).await.unwrap();
        task.abort();
        assert_eq!(first, second);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn negative_cache_treats_high_bit_soa_ttl_as_zero_and_recovers() {
        for (rr_ttl, minimum) in [
            (0x8000_0000_u32, 100_u32),
            (0x8000_0001_u32, 100_u32),
            (0xffff_ffff_u32, 100_u32),
            (100_u32, 0x8000_0001_u32),
        ] {
            assert_requeries_and_recovers("highbit-soa.test", move |q| {
                build_custom_dns_response(q, 3, false, &[], Some((rr_ttl, minimum)))
            })
            .await;
        }

        // Valid maximum RFC 2181 SOA TTL (0x7fff_ffff) still negatively caches normally.
        let (addr, count, task) = spawn_counting_udp_dns(|q, _| {
            build_custom_dns_response(q, 3, false, &[], Some((0x7fff_ffff, 0x7fff_ffff)))
        })
        .await;
        let cfg = DnsSection {
            mode: DnsMode::Async,
            ip_strategy: DnsIpStrategy::Ipv4Only,
            use_hosts_file: false,
            cache_negative_ttl_secs: 30,
            upstreams: vec![format!("udp://{addr}")],
            ..DnsSection::default()
        };
        let resolver = ResolverBudget::from_config(&cfg).unwrap().connection();
        assert_eq!(
            resolver
                .lookup("max-valid-neg.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        assert_eq!(
            resolver
                .lookup("max-valid-neg.test".into(), 443)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        task.abort();
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn positive_cache_zero_ttl_control_requeries_upstream() {
        assert_requeries_and_recovers("zero-ttl.test", |q| {
            build_custom_dns_response(q, 0, false, &[(1, 0, &[192, 0, 2, 1])], None)
        })
        .await;
    }

    fn build_soa_response_with_owner(
        q: &[u8],
        rcode: u8,
        answers: &[(u16, u32, &[u8])],
        owner: &[u8],
    ) -> Vec<u8> {
        let mut resp = build_custom_dns_response(q, rcode, false, answers, Some((120, 60)));
        let owner_pos = resp.len() - 33;
        assert_eq!(resp[owner_pos], 0);
        resp.splice(owner_pos..=owner_pos, owner.iter().copied());
        resp
    }

    #[tokio::test]
    async fn doh_h1_and_h2_non_utf8_age_preserves_answer_and_skips_cache() {
        let dir = ScratchDir::new("masque-doh-non-utf8-age");
        let mut age_map = std::collections::HashMap::new();
        for transport in ["h2", "h1"] {
            age_map.insert(
                format!("age-octet-{transport}.example.test"),
                vec![vec![0xff]],
            );
        }
        let (ca_path, h2_addr, h1_addr, counts, h2_task, h1_task) =
            spawn_doh_age_servers(&dir.0, Arc::new(std::sync::Mutex::new(age_map))).await;

        for (label, addr) in [("h2", h2_addr), ("h1", h1_addr)] {
            let host = format!("age-octet-{label}.example.test");
            let dns = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: DnsIpStrategy::Ipv4Only,
                use_hosts_file: false,
                ca_cert_path: Some(ca_path.clone()),
                upstreams: vec![format!("https://{addr}/dns-query#dns.example.test")],
                ..DnsSection::default()
            };
            let resolver = ResolverBudget::from_config(&dns).unwrap().connection();
            let first = resolver.lookup(host.clone(), 443).await.unwrap();
            let second = resolver.lookup(host.clone(), 443).await.unwrap();
            assert_eq!(
                first[0].ip(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                "{label}"
            );
            assert_eq!(
                second[0].ip(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                "{label}"
            );
            assert_eq!(
                counts.lock().unwrap().get(&host).copied(),
                Some(2),
                "{label}"
            );
        }

        h2_task.abort();
        h1_task.abort();
    }

    #[tokio::test]
    async fn negative_cache_rejects_unrelated_zone_soa_on_nodata_and_recovers() {
        assert_requeries_and_recovers("sample.example.test", |q| {
            build_soa_response_with_owner(q, 0, &[], b"\x05other\x04test\0")
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_rejects_unrelated_zone_soa_on_nxdomain_and_recovers() {
        assert_requeries_and_recovers("sample.example.test", |q| {
            build_soa_response_with_owner(q, 3, &[], b"\x05other\x04test\0")
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_rejects_pseudo_suffix_soa_and_recovers() {
        assert_requeries_and_recovers("sample.example.test", |q| {
            build_soa_response_with_owner(q, 3, &[], b"\x05ample\x04test\0")
        })
        .await;
        assert_requeries_and_recovers("badexample.test", |q| {
            build_soa_response_with_owner(q, 0, &[], b"\x07example\x04test\0")
        })
        .await;
    }

    #[tokio::test]
    async fn negative_cache_validates_cross_zone_cname_final_target_soa() {
        for rcode in [3_u8, 0_u8] {
            assert_requeries_and_recovers("alias.example.test", move |q| {
                build_soa_response_with_owner(
                    q,
                    rcode,
                    &[(5, 60, b"\x03dst\x05other\x04test\0")],
                    b"\x07example\x04test\0",
                )
            })
            .await;
        }

        // Control: SOA matching the CNAME final target zone (or root) caches normally.
        for owner in [b"\x05other\x04test\0".as_slice(), b"\0".as_slice()] {
            let owner = owner.to_vec();
            let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
                build_soa_response_with_owner(
                    q,
                    3,
                    &[(5, 60, b"\x03dst\x05other\x04test\0")],
                    &owner,
                )
            })
            .await;
            let cfg = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: DnsIpStrategy::Ipv4Only,
                use_hosts_file: false,
                upstreams: vec![format!("udp://{addr}")],
                ..DnsSection::default()
            };
            let budget = ResolverBudget::from_config(&cfg).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    budget
                        .connection()
                        .lookup("alias.example.test".to_owned(), 443)
                        .await
                        .unwrap_err()
                        .kind(),
                    ErrorKind::NotFound
                );
            }
            task.abort();
            assert_eq!(count.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn negative_cache_accepts_same_parent_and_root_zone_soa() {
        for owner in [
            b"\x06sample\x07example\x04test\0".as_slice(),
            b"\x07EXAMPLE\x04TEST\0".as_slice(),
            b"\0".as_slice(),
        ] {
            let owner = owner.to_vec();
            let (addr, count, task) = spawn_counting_udp_dns(move |q, _| {
                build_soa_response_with_owner(q, 3, &[], &owner)
            })
            .await;
            let cfg = DnsSection {
                mode: DnsMode::Async,
                ip_strategy: DnsIpStrategy::Ipv4Only,
                use_hosts_file: false,
                upstreams: vec![format!("udp://{addr}")],
                ..DnsSection::default()
            };
            let budget = ResolverBudget::from_config(&cfg).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    budget
                        .connection()
                        .lookup("sample.example.test".to_owned(), 443)
                        .await
                        .unwrap_err()
                        .kind(),
                    ErrorKind::NotFound
                );
            }
            task.abort();
            assert_eq!(count.load(Ordering::SeqCst), 1);
        }
    }
}
