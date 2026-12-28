//! Pure, zero-dependency protocol state machine for `CONNECT-UDP Bind`
//! (`draft-ietf-masque-connect-udp-listen`).
//!
//! Kept isolated from `masque-wire`, Tokio, `quiche`, and `h2` so both
//! production code and `verification/rust` Kani proof harnesses execute the
//! exact same decision logic.

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Default per-tunnel active compression context limit.
pub const DEFAULT_BIND_MAX_CONTEXTS: usize = 64;

/// Hard upper bound on configurable `udp_proxy.bind_max_contexts`.
pub const MAX_BIND_MAX_CONTEXTS: usize = 256;

/// Bounded per-tunnel history of distinct client-allocated Context IDs so closed
/// or rejected Context IDs cannot be reused later in the tunnel's lifetime.
pub const MAX_SEEN_CLIENT_CONTEXT_IDS: usize = 1024;

/// Parsed Structured Field Boolean HTTP header state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HeaderBoolState {
    #[default]
    Absent,
    True,
    False,
    Invalid,
}

/// Parsed URI target shape for a `CONNECT-UDP` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriTargetKind<T> {
    Invalid,
    Wildcard,
    Concrete(T),
}

/// Target binding carried by a `COMPRESSION_ASSIGN` capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignTarget {
    Uncompressed,
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
}

/// Input tuple for registering one Context ID in [`UdpBindContextTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignInput {
    pub context_id: u64,
    pub target: AssignTarget,
}

/// Transport-neutral classification of an incoming `CONNECT-UDP` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpRequestMode<T> {
    /// Traditional single-target RFC 9298 `CONNECT-UDP` (Context ID 0 only).
    Connected(T),
    /// Wildcard `*/*` bound UDP (`Connect-UDP-Bind: ?1`; Context ID 0 forbidden).
    BoundWildcard,
    /// Concrete `target_host`/`target_port` with `Connect-UDP-Bind: ?1`
    /// (Context ID 0 compresses `target`, while Context IDs > 0 multiplex peers).
    BoundTarget(T),
}

/// Classify a `CONNECT-UDP` request across HTTP/2 and HTTP/3 identically.
pub fn classify_udp_request<T>(
    target: UriTargetKind<T>,
    connect_udp_bind: HeaderBoolState,
    capsule_protocol: HeaderBoolState,
    require_capsule_protocol: bool,
    enable_bind: bool,
) -> Result<UdpRequestMode<T>, u16> {
    if require_capsule_protocol && capsule_protocol != HeaderBoolState::True {
        return Err(400);
    }
    // `draft-ietf-masque-connect-udp-listen` §6: non-boolean or duplicate
    // `Connect-UDP-Bind` headers MUST be treated as if the field were omitted.
    if capsule_protocol == HeaderBoolState::Invalid {
        return Err(400);
    }
    match target {
        UriTargetKind::Invalid => Err(400),
        UriTargetKind::Wildcard => {
            if connect_udp_bind != HeaderBoolState::True
                || capsule_protocol == HeaderBoolState::False
            {
                return Err(400);
            }
            if !enable_bind {
                return Err(501);
            }
            Ok(UdpRequestMode::BoundWildcard)
        }
        UriTargetKind::Concrete(udp_target) => {
            if connect_udp_bind == HeaderBoolState::True {
                if capsule_protocol == HeaderBoolState::False {
                    return Err(400);
                }
                if enable_bind {
                    Ok(UdpRequestMode::BoundTarget(udp_target))
                } else {
                    Ok(UdpRequestMode::Connected(udp_target))
                }
            } else {
                Ok(UdpRequestMode::Connected(udp_target))
            }
        }
    }
}

/// Reason a bound UDP setup cannot advertise any usable public address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindFamilyError {
    PolicyDenied,
    NoAdvertisedAddress,
}

/// Local socket bind + `Proxy-Public-Address` plan for one IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindSocketPlan<A> {
    /// Auto-selected listener IP: bind strictly to this local IP and advertise it.
    StrictLocal(A),
    /// Configured NAT mapping: bind strictly to `local` and advertise `advertised`.
    ExplicitNat { local: A, advertised: A },
    /// Explicitly configured public IP without an explicit local override:
    /// try binding `advertised`; if the host rejects `AddrNotAvailable` (e.g., NAT),
    /// fall back to binding `nat_fallback` (or unspecified if none) while still
    /// advertising `advertised`.
    PublicWithNatFallback {
        advertised: A,
        nat_fallback: Option<A>,
    },
}

impl<A: Copy> BindSocketPlan<A> {
    /// Address advertised in `Proxy-Public-Address`.
    #[inline]
    pub const fn advertised(self) -> A {
        match self {
            Self::StrictLocal(ip)
            | Self::ExplicitNat { advertised: ip, .. }
            | Self::PublicWithNatFallback { advertised: ip, .. } => ip,
        }
    }
}

/// Public IP addresses and local socket bind plans selected for a bound UDP tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedBindFamilies {
    pub ipv4: Option<BindSocketPlan<Ipv4Addr>>,
    pub ipv6: Option<BindSocketPlan<Ipv6Addr>>,
}

/// Determine which IP address family socket(s), local bind addresses, and
/// `Proxy-Public-Address` entries a bound UDP tunnel may open and advertise.
pub fn select_bind_families(
    configured_public_v4: Option<Ipv4Addr>,
    configured_public_v6: Option<Ipv6Addr>,
    configured_local_v4: Option<Ipv4Addr>,
    configured_local_v6: Option<Ipv6Addr>,
    listener_ip: IpAddr,
    policy_allows_v4: bool,
    policy_allows_v6: bool,
) -> Result<SelectedBindFamilies, BindFamilyError> {
    if !policy_allows_v4 && !policy_allows_v6 {
        return Err(BindFamilyError::PolicyDenied);
    }

    let valid_v4 = |ip: Ipv4Addr| !ip.is_unspecified() && !ip.is_multicast();
    let valid_v6 =
        |ip: Ipv6Addr| !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none();

    let canonical_listener = listener_ip.to_canonical();
    let listener_v4 = match canonical_listener {
        IpAddr::V4(v4) if valid_v4(v4) => Some(v4),
        _ => None,
    };
    let listener_v6 = match canonical_listener {
        IpAddr::V6(v6) if valid_v6(v6) => Some(v6),
        _ => None,
    };

    let auto_from_listener = configured_public_v4.is_none() && configured_public_v6.is_none();
    let plan_v4 = if auto_from_listener {
        listener_v4.map(BindSocketPlan::StrictLocal)
    } else {
        configured_public_v4
            .filter(|ip| valid_v4(*ip))
            .map(|advertised| {
                if let Some(local) = configured_local_v4.filter(|ip| valid_v4(*ip)) {
                    BindSocketPlan::ExplicitNat { local, advertised }
                } else {
                    BindSocketPlan::PublicWithNatFallback {
                        advertised,
                        nat_fallback: listener_v4,
                    }
                }
            })
    };
    let plan_v6 = if auto_from_listener {
        listener_v6.map(BindSocketPlan::StrictLocal)
    } else {
        configured_public_v6
            .filter(|ip| valid_v6(*ip))
            .map(|advertised| {
                if let Some(local) = configured_local_v6.filter(|ip| valid_v6(*ip)) {
                    BindSocketPlan::ExplicitNat { local, advertised }
                } else {
                    BindSocketPlan::PublicWithNatFallback {
                        advertised,
                        nat_fallback: listener_v6,
                    }
                }
            })
    };

    let ipv4 = plan_v4.filter(|_| policy_allows_v4);
    let ipv6 = plan_v6.filter(|_| policy_allows_v6);
    if ipv4.is_none() && ipv6.is_none() {
        return Err(BindFamilyError::NoAdvertisedAddress);
    }
    Ok(SelectedBindFamilies { ipv4, ipv6 })
}

/// Canonicalize IPv4-mapped IPv6 addresses to native IPv4 and zero flow/scope.
#[inline]
pub fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        },
    }
}

/// Reject port 0, unspecified addresses, and multicast destinations/sources.
#[inline]
pub fn is_valid_unicast_udp_peer(addr: SocketAddr) -> bool {
    let addr = canonical_socket_addr(addr);
    addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIdState {
    Active,
    ProxyRejected,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveContext {
    Uncompressed,
    Compressed(SocketAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextEntry {
    pub id: u64,
    pub kind: ActiveContext,
}

/// Pure zero-heap step outcome for `evaluate_assign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignStep {
    Ack(ContextEntry),
    RejectPolicy(u64),
    RejectCapacityOrFamily(u64),
    AbortStream,
}

/// Evaluate a client `COMPRESSION_ASSIGN` capsule against borrowed state slices.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_assign(
    initial_context_zero: Option<SocketAddr>,
    active: &[ContextEntry],
    seen: &[(u64, ClientIdState)],
    max_contexts: usize,
    max_seen_ids: usize,
    assign: AssignInput,
    policy_allows: impl FnOnce(SocketAddr) -> bool,
    family_supported: impl FnOnce(bool) -> bool,
) -> AssignStep {
    let id = assign.context_id;
    // Clients allocate even Context IDs > 0 only; repeated IDs or ID exhaustion abort.
    if id == 0
        || !id.is_multiple_of(2)
        || seen.iter().any(|&(k, _)| k == id)
        || seen.len() >= max_seen_ids
    {
        return AssignStep::AbortStream;
    }

    let requested = match assign.target {
        AssignTarget::Uncompressed => {
            if active
                .iter()
                .any(|entry| matches!(entry.kind, ActiveContext::Uncompressed))
            {
                return AssignStep::AbortStream;
            }
            ActiveContext::Uncompressed
        }
        AssignTarget::V4(ip, port) => {
            let peer = canonical_socket_addr(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            if initial_context_zero == Some(peer)
                || active
                    .iter()
                    .any(|entry| entry.kind == ActiveContext::Compressed(peer))
            {
                return AssignStep::AbortStream;
            }
            ActiveContext::Compressed(peer)
        }
        AssignTarget::V6(ip, port) => {
            if ip.to_ipv4_mapped().is_some() {
                return AssignStep::RejectCapacityOrFamily(id);
            }
            let peer = canonical_socket_addr(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)));
            if initial_context_zero == Some(peer)
                || active
                    .iter()
                    .any(|entry| entry.kind == ActiveContext::Compressed(peer))
            {
                return AssignStep::AbortStream;
            }
            ActiveContext::Compressed(peer)
        }
    };

    if active.len() >= max_contexts {
        return AssignStep::RejectCapacityOrFamily(id);
    }

    if let ActiveContext::Compressed(peer) = requested {
        if !is_valid_unicast_udp_peer(peer) || !family_supported(peer.is_ipv4()) {
            return AssignStep::RejectCapacityOrFamily(id);
        }
        if !policy_allows(peer) {
            return AssignStep::RejectPolicy(id);
        }
    }

    AssignStep::Ack(ContextEntry {
        id,
        kind: requested,
    })
}

/// Evaluate a client `COMPRESSION_CLOSE` capsule against borrowed seen-ID history.
pub fn evaluate_close(
    seen: &[(u64, ClientIdState)],
    context_id: u64,
) -> (CloseOutcome, Option<usize>) {
    if context_id == 0 || !context_id.is_multiple_of(2) {
        return (CloseOutcome::AbortStream, None);
    }
    let Some(idx) = seen.iter().position(|&(k, _)| k == context_id) else {
        return (CloseOutcome::AbortStream, None);
    };
    let outcome = if seen[idx].1 == ClientIdState::Active {
        CloseOutcome::Closed
    } else {
        CloseOutcome::AlreadyClosed
    };
    (outcome, Some(idx))
}

/// Evaluate an outbound client HTTP Datagram against borrowed context entries.
#[allow(clippy::too_many_arguments)]
pub fn resolve_egress_in<'a>(
    initial_context_zero: Option<SocketAddr>,
    active: &[ContextEntry],
    context_id: u64,
    payload_after_context: &'a [u8],
    max_udp_payload: usize,
    decode_uncompressed: impl FnOnce(&'a [u8]) -> Option<(SocketAddr, &'a [u8])>,
    policy_allows: impl FnOnce(SocketAddr) -> bool,
    family_supported: impl FnOnce(bool) -> bool,
) -> EgressDecision<'a> {
    if context_id == 0 {
        let Some(peer) = initial_context_zero else {
            return EgressDecision::AbortStream;
        };
        if payload_after_context.len() > max_udp_payload {
            return EgressDecision::AbortStream;
        }
        if !is_valid_unicast_udp_peer(peer)
            || !family_supported(peer.is_ipv4())
            || !policy_allows(peer)
        {
            return EgressDecision::DropPolicy;
        }
        return EgressDecision::Forward {
            peer,
            udp_payload: payload_after_context,
        };
    }

    let Some(entry) = active.iter().find(|entry| entry.id == context_id) else {
        return EgressDecision::DropUnknownContext;
    };

    match entry.kind {
        ActiveContext::Compressed(peer) => {
            if payload_after_context.len() > max_udp_payload {
                return EgressDecision::AbortStream;
            }
            if !is_valid_unicast_udp_peer(peer)
                || !family_supported(peer.is_ipv4())
                || !policy_allows(peer)
            {
                return EgressDecision::DropPolicy;
            }
            EgressDecision::Forward {
                peer,
                udp_payload: payload_after_context,
            }
        }
        ActiveContext::Uncompressed => {
            let Some((raw_peer, udp_payload)) = decode_uncompressed(payload_after_context) else {
                return EgressDecision::DropMalformedPayload;
            };
            if udp_payload.len() > max_udp_payload {
                return EgressDecision::AbortStream;
            }
            if matches!(raw_peer, SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some()) {
                return EgressDecision::DropPolicy;
            }
            let peer = canonical_socket_addr(raw_peer);
            if !is_valid_unicast_udp_peer(peer)
                || !family_supported(peer.is_ipv4())
                || !policy_allows(peer)
            {
                return EgressDecision::DropPolicy;
            }
            EgressDecision::Forward { peer, udp_payload }
        }
    }
}

/// Evaluate an inbound target-to-client UDP packet against borrowed context entries.
pub fn resolve_ingress_in(
    initial_context_zero: Option<SocketAddr>,
    active: &[ContextEntry],
    raw_peer: SocketAddr,
    policy_allows: impl FnOnce(SocketAddr) -> bool,
) -> IngressDecision {
    let peer = canonical_socket_addr(raw_peer);
    if !is_valid_unicast_udp_peer(peer) || !policy_allows(peer) {
        return IngressDecision::DropPolicy;
    }
    if initial_context_zero == Some(peer) {
        return IngressDecision::ForwardCompressed { context_id: 0 };
    }
    if let Some(compressed) = active
        .iter()
        .find(|entry| entry.kind == ActiveContext::Compressed(peer))
    {
        return IngressDecision::ForwardCompressed {
            context_id: compressed.id,
        };
    }
    if let Some(uncompressed) = active
        .iter()
        .find(|entry| entry.kind == ActiveContext::Uncompressed)
    {
        return IngressDecision::ForwardUncompressed {
            context_id: uncompressed.id,
            peer,
        };
    }
    IngressDecision::DropNoContext
}

/// Whether an unstarted queued capsule output entry belongs to `closed_context_id`
/// and must be removed on `COMPRESSION_CLOSE` (`draft-ietf-masque-connect-udp-listen` §3.3).
///
/// An entry at `index == 0` with `front_offset > 0` has already written a prefix to
/// the HTTP/3 stream and MUST NOT be removed mid-capsule.
#[inline]
pub const fn should_purge_queued_capsule(
    index: usize,
    front_offset: usize,
    entry_context_id: Option<u64>,
    closed_context_id: u64,
) -> bool {
    !(index == 0 && front_offset > 0)
        && matches!(entry_context_id, Some(id) if id == closed_context_id)
}

/// Whether a queued native QUIC DATAGRAM belongs to `(closed_stream_id, closed_context_id)`
/// and must be purged on `COMPRESSION_CLOSE`.
#[inline]
pub const fn should_purge_native_datagram(
    dgram_stream_id: u64,
    dgram_context_id: u64,
    closed_stream_id: u64,
    closed_context_id: u64,
) -> bool {
    dgram_stream_id == closed_stream_id && dgram_context_id == closed_context_id
}

/// Result of handling a client `COMPRESSION_ASSIGN` capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOutcome {
    Ack(u64),
    ClosePolicy(u64),
    CloseCapacityOrFamily(u64),
    AbortStream,
}

impl AssignOutcome {
    /// Every valid ASSIGN needs an ACK or CLOSE. If it cannot be queued,
    /// abort this stream instead of waiting for peer flow control (§9).
    pub fn with_reply_capacity(self, available: usize) -> Self {
        if available == 0 {
            Self::AbortStream
        } else {
            self
        }
    }
}

/// Result of handling a client `COMPRESSION_ACK` capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckOutcome {
    AbortStream,
}

/// Result of handling a client `COMPRESSION_CLOSE` capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    Closed,
    AlreadyClosed,
    AbortStream,
}

/// Decision for one outbound client-to-target HTTP Datagram payload (after Context ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressDecision<'a> {
    Forward {
        peer: SocketAddr,
        udp_payload: &'a [u8],
    },
    DropPolicy,
    DropMalformedPayload,
    DropUnknownContext,
    AbortStream,
}

/// Decision for one inbound target-to-client UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressDecision {
    ForwardCompressed { context_id: u64 },
    ForwardUncompressed { context_id: u64, peer: SocketAddr },
    DropPolicy,
    DropNoContext,
}

/// Bounded per-tunnel Context ID table enforcing `draft-ietf-masque-connect-udp-listen`.
#[derive(Debug, Clone)]
pub struct UdpBindContextTable {
    initial_context_zero: Option<SocketAddr>,
    max_contexts: usize,
    max_seen_ids: usize,
    active: Vec<ContextEntry>,
    seen_client_ids: Vec<(u64, ClientIdState)>,
}

impl UdpBindContextTable {
    pub fn new(
        initial_context_zero: Option<SocketAddr>,
        max_contexts: usize,
        max_seen_ids: usize,
    ) -> Self {
        Self {
            initial_context_zero: initial_context_zero.map(canonical_socket_addr),
            max_contexts: max_contexts.min(MAX_BIND_MAX_CONTEXTS),
            max_seen_ids,
            active: Vec::new(),
            seen_client_ids: Vec::new(),
        }
    }

    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    pub fn seen_len(&self) -> usize {
        self.seen_client_ids.len()
    }

    pub fn initial_context_zero(&self) -> Option<SocketAddr> {
        self.initial_context_zero
    }

    pub fn has_context(&self, id: u64) -> bool {
        self.active.iter().any(|entry| entry.id == id)
    }

    pub fn is_context_active(&self, context_id: u64) -> bool {
        if context_id == 0 {
            self.initial_context_zero.is_some()
        } else {
            self.has_context(context_id)
        }
    }

    fn insert_seen(&mut self, id: u64, state: ClientIdState) {
        if !self.seen_client_ids.iter().any(|&(k, _)| k == id) {
            self.seen_client_ids.push((id, state));
        }
    }

    /// Process a client `COMPRESSION_ASSIGN` capsule.
    pub fn on_compression_assign(
        &mut self,
        assign: AssignInput,
        policy_allows: impl FnOnce(SocketAddr) -> bool,
        family_supported: impl FnOnce(bool) -> bool,
    ) -> AssignOutcome {
        match evaluate_assign(
            self.initial_context_zero,
            &self.active,
            &self.seen_client_ids,
            self.max_contexts,
            self.max_seen_ids,
            assign,
            policy_allows,
            family_supported,
        ) {
            AssignStep::Ack(entry) => {
                self.insert_seen(entry.id, ClientIdState::Active);
                self.active.push(entry);
                AssignOutcome::Ack(entry.id)
            }
            AssignStep::RejectPolicy(id) => {
                self.insert_seen(id, ClientIdState::ProxyRejected);
                AssignOutcome::ClosePolicy(id)
            }
            AssignStep::RejectCapacityOrFamily(id) => {
                self.insert_seen(id, ClientIdState::ProxyRejected);
                AssignOutcome::CloseCapacityOrFamily(id)
            }
            AssignStep::AbortStream => AssignOutcome::AbortStream,
        }
    }

    /// Process a client `COMPRESSION_ACK`. Because the proxy never allocates odd
    /// contexts, any client `COMPRESSION_ACK` is unsolicited and aborts the stream.
    pub fn on_compression_ack(&self, _context_id: u64) -> AckOutcome {
        AckOutcome::AbortStream
    }

    /// Process a client `COMPRESSION_CLOSE` capsule.
    pub fn on_compression_close(&mut self, context_id: u64) -> CloseOutcome {
        let (outcome, idx) = evaluate_close(&self.seen_client_ids, context_id);
        if let Some(idx) = idx {
            self.seen_client_ids[idx].1 = ClientIdState::Closed;
        }
        if outcome == CloseOutcome::Closed {
            self.active.retain(|entry| entry.id != context_id);
        }
        outcome
    }

    /// Resolve an outbound client HTTP Datagram after its `Context ID` varint.
    pub fn resolve_egress<'a>(
        &self,
        context_id: u64,
        payload_after_context: &'a [u8],
        max_udp_payload: usize,
        decode_uncompressed: impl FnOnce(&'a [u8]) -> Option<(SocketAddr, &'a [u8])>,
        policy_allows: impl FnOnce(SocketAddr) -> bool,
        family_supported: impl FnOnce(bool) -> bool,
    ) -> EgressDecision<'a> {
        resolve_egress_in(
            self.initial_context_zero,
            &self.active,
            context_id,
            payload_after_context,
            max_udp_payload,
            decode_uncompressed,
            policy_allows,
            family_supported,
        )
    }

    /// Resolve an inbound UDP packet from `peer` back to the client.
    pub fn resolve_ingress(
        &self,
        raw_peer: SocketAddr,
        policy_allows: impl FnOnce(SocketAddr) -> bool,
    ) -> IngressDecision {
        resolve_ingress_in(
            self.initial_context_zero,
            &self.active,
            raw_peer,
            policy_allows,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_peer(last_octet: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 0, 2, last_octet),
            port,
        ))
    }

    #[test]
    fn request_classification_matches_protocol_rules() {
        let target = UriTargetKind::Concrete(("192.0.2.1", 443));
        let wildcard: UriTargetKind<(&str, u16)> = UriTargetKind::Wildcard;

        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::True,
                HeaderBoolState::True,
                true,
                true,
            ),
            Ok(UdpRequestMode::BoundWildcard)
        );
        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::True,
                HeaderBoolState::Absent,
                false,
                true,
            ),
            Ok(UdpRequestMode::BoundWildcard)
        );
        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::True,
                HeaderBoolState::False,
                false,
                true,
            ),
            Err(400)
        );
        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::Absent,
                HeaderBoolState::True,
                false,
                true,
            ),
            Err(400)
        );
        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::True,
                HeaderBoolState::True,
                false,
                false,
            ),
            Err(501)
        );
        assert_eq!(
            classify_udp_request(
                target.clone(),
                HeaderBoolState::True,
                HeaderBoolState::True,
                true,
                false,
            ),
            Ok(UdpRequestMode::Connected(("192.0.2.1", 443)))
        );
        assert_eq!(
            classify_udp_request(
                target.clone(),
                HeaderBoolState::Invalid,
                HeaderBoolState::True,
                true,
                true,
            ),
            Ok(UdpRequestMode::Connected(("192.0.2.1", 443)))
        );
        assert_eq!(
            classify_udp_request(
                wildcard.clone(),
                HeaderBoolState::Invalid,
                HeaderBoolState::True,
                true,
                true,
            ),
            Err(400)
        );
        assert_eq!(
            classify_udp_request(
                target,
                HeaderBoolState::True,
                HeaderBoolState::True,
                true,
                true,
            ),
            Ok(UdpRequestMode::BoundTarget(("192.0.2.1", 443)))
        );
    }

    #[test]
    fn context_table_enforces_parity_duplicates_capacity_close_and_precedence() {
        let mut table = UdpBindContextTable::new(None, 2, 16);
        let peer_a = Ipv4Addr::new(192, 0, 2, 10);
        let peer_b = Ipv4Addr::new(192, 0, 2, 20);

        for bad_id in [0, 1, 3] {
            assert_eq!(
                table.on_compression_assign(
                    AssignInput {
                        context_id: bad_id,
                        target: AssignTarget::Uncompressed,
                    },
                    |_| true,
                    |_| true,
                ),
                AssignOutcome::AbortStream
            );
        }

        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 2,
                    target: AssignTarget::Uncompressed,
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(2)
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 4,
                    target: AssignTarget::V4(peer_a, 5000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(4)
        );

        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 6,
                    target: AssignTarget::Uncompressed,
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::AbortStream
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 6,
                    target: AssignTarget::V4(peer_a, 5000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::AbortStream
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 6,
                    target: AssignTarget::V6(peer_a.to_ipv6_mapped(), 5000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::CloseCapacityOrFamily(6)
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 6,
                    target: AssignTarget::V4(peer_b, 6000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::AbortStream
        );

        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 8,
                    target: AssignTarget::V4(peer_b, 6000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::CloseCapacityOrFamily(8)
        );
        assert_eq!(table.on_compression_close(8), CloseOutcome::AlreadyClosed);
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 8,
                    target: AssignTarget::V4(peer_b, 6000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::AbortStream
        );

        assert_eq!(
            table.resolve_ingress(v4_peer(10, 5000), |_| true),
            IngressDecision::ForwardCompressed { context_id: 4 }
        );
        assert_eq!(
            table.resolve_ingress(v4_peer(20, 6000), |_| true),
            IngressDecision::ForwardUncompressed {
                context_id: 2,
                peer: v4_peer(20, 6000)
            }
        );

        assert_eq!(table.on_compression_close(4), CloseOutcome::Closed);
        assert_eq!(table.active_len(), 1);
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 4,
                    target: AssignTarget::V4(peer_a, 5000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::AbortStream
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 10,
                    target: AssignTarget::V4(peer_a, 5000),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(10)
        );

        assert_eq!(
            table.resolve_egress(0, b"hi", 64, |_| None, |_| true, |_| true),
            EgressDecision::AbortStream
        );
        assert_eq!(table.on_compression_ack(10), AckOutcome::AbortStream);
    }

    #[test]
    fn resolve_egress_enforces_exact_udp_payload_limit_and_rejects_mapped_v6() {
        let peer = v4_peer(10, 5000);
        let mut table = UdpBindContextTable::new(Some(peer), 4, 16);
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 2,
                    target: AssignTarget::Uncompressed,
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(2)
        );
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 4,
                    target: AssignTarget::V4(Ipv4Addr::new(192, 0, 2, 11), 5001),
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(4)
        );

        // Context 0 and compressed context enforce exact max_udp_payload.
        assert!(matches!(
            table.resolve_egress(0, b"abcd", 4, |_| None, |_| true, |_| true),
            EgressDecision::Forward { .. }
        ));
        assert_eq!(
            table.resolve_egress(0, b"abcde", 4, |_| None, |_| true, |_| true),
            EgressDecision::AbortStream
        );
        assert!(matches!(
            table.resolve_egress(4, b"abcd", 4, |_| None, |_| true, |_| true),
            EgressDecision::Forward { .. }
        ));
        assert_eq!(
            table.resolve_egress(4, b"abcde", 4, |_| None, |_| true, |_| true),
            EgressDecision::AbortStream
        );

        // Uncompressed checks UDP payload length, not header + payload length.
        let fake_header = [0u8; 7];
        let ok_uncompressed = [&fake_header[..], b"abcd"].concat();
        let over_uncompressed = [&fake_header[..], b"abcde"].concat();
        fn decode_uncompressed(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
            let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 5000));
            Some((peer, &data[7..]))
        }
        assert_eq!(
            table.resolve_egress(
                2,
                &ok_uncompressed,
                4,
                decode_uncompressed,
                |_| true,
                |_| true
            ),
            EgressDecision::Forward {
                peer,
                udp_payload: b"abcd",
            }
        );
        assert_eq!(
            table.resolve_egress(
                2,
                &over_uncompressed,
                4,
                decode_uncompressed,
                |_| true,
                |_| true
            ),
            EgressDecision::AbortStream
        );

        // Mapped IPv6 addresses in uncompressed egress are dropped before canonicalization.
        let mapped_v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
            5000,
            0,
            0,
        ));
        assert_eq!(
            table.resolve_egress(
                2,
                &ok_uncompressed,
                4,
                |data| Some((mapped_v6, &data[7..])),
                |_| true,
                |_| true
            ),
            EgressDecision::DropPolicy
        );
    }

    #[test]
    fn select_bind_families_never_leaks_listener_ip_when_public_addresses_configured() {
        let cfg_v4 = Some(Ipv4Addr::new(198, 51, 100, 1));
        let listener_v6 = IpAddr::V6("2001:db8::99".parse().unwrap());
        assert_eq!(
            select_bind_families(cfg_v4, None, None, None, listener_v6, true, true),
            Ok(SelectedBindFamilies {
                ipv4: Some(BindSocketPlan::PublicWithNatFallback {
                    advertised: Ipv4Addr::new(198, 51, 100, 1),
                    nat_fallback: None,
                }),
                ipv6: None,
            })
        );
        let listener_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let cfg_v6 = Some("2001:db8::1".parse().unwrap());
        assert_eq!(
            select_bind_families(None, cfg_v6, None, None, listener_v4, true, true),
            Ok(SelectedBindFamilies {
                ipv4: None,
                ipv6: Some(BindSocketPlan::PublicWithNatFallback {
                    advertised: "2001:db8::1".parse().unwrap(),
                    nat_fallback: None,
                }),
            })
        );
        assert_eq!(
            select_bind_families(None, None, None, None, listener_v4, true, true),
            Ok(SelectedBindFamilies {
                ipv4: Some(BindSocketPlan::StrictLocal(Ipv4Addr::new(10, 0, 0, 5))),
                ipv6: None,
            })
        );
        assert_eq!(
            select_bind_families(
                Some(Ipv4Addr::new(203, 0, 113, 10)),
                None,
                Some(Ipv4Addr::new(10, 0, 0, 9)),
                None,
                listener_v4,
                true,
                true,
            ),
            Ok(SelectedBindFamilies {
                ipv4: Some(BindSocketPlan::ExplicitNat {
                    local: Ipv4Addr::new(10, 0, 0, 9),
                    advertised: Ipv4Addr::new(203, 0, 113, 10),
                }),
                ipv6: None,
            })
        );
    }

    #[test]
    fn close_purge_predicates_protect_partial_front_and_unrelated_entries() {
        assert!(!should_purge_queued_capsule(0, 1, Some(2), 2));
        assert!(should_purge_queued_capsule(0, 0, Some(2), 2));
        assert!(should_purge_queued_capsule(1, 5, Some(2), 2));
        assert!(!should_purge_queued_capsule(1, 0, None, 2));
        assert!(!should_purge_queued_capsule(1, 0, Some(4), 2));
        assert!(should_purge_native_datagram(8, 2, 8, 2));
        assert!(!should_purge_native_datagram(8, 4, 8, 2));
        assert!(!should_purge_native_datagram(12, 2, 8, 2));

        let mut table = UdpBindContextTable::new(Some(v4_peer(1, 443)), 4, 16);
        assert!(table.is_context_active(0));
        assert!(!table.is_context_active(2));
        assert_eq!(
            table.on_compression_assign(
                AssignInput {
                    context_id: 2,
                    target: AssignTarget::Uncompressed,
                },
                |_| true,
                |_| true,
            ),
            AssignOutcome::Ack(2)
        );
        assert!(table.is_context_active(2));
        assert_eq!(table.on_compression_close(2), CloseOutcome::Closed);
        assert!(!table.is_context_active(2));
    }

    #[test]
    fn dst_udp_bind_context_table_chaos_oracle_64_seeds() {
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

        let max_ctx_choices = [1usize, 2, 4, 8, 16];
        let max_seen_choices = [4usize, 12, 32, 64];
        let peers_v4 = [
            v4_peer(1, 5001),
            v4_peer(2, 5002),
            v4_peer(3, 5003),
            v4_peer(4, 5004),
            v4_peer(5, 5005),
        ];
        let peers_v6 = [
            SocketAddr::V6(SocketAddrV6::new(
                "2001:db8::1".parse().unwrap(),
                6001,
                0,
                0,
            )),
            SocketAddr::V6(SocketAddrV6::new(
                "2001:db8::2".parse().unwrap(),
                6002,
                0,
                0,
            )),
            SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
                5001,
                0,
                0,
            )),
        ];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x4f1b_a29d_73e8_c610);
            let max_contexts = max_ctx_choices[rng.next_u64() as usize % max_ctx_choices.len()];
            let max_seen_ids = max_seen_choices[rng.next_u64() as usize % max_seen_choices.len()];
            let initial_c0 = if (rng.next_u64() & 1) == 1 {
                Some(peers_v4[0])
            } else {
                None
            };
            let mut table = UdpBindContextTable::new(initial_c0, max_contexts, max_seen_ids);

            let mut oracle_active: Vec<(u64, ActiveContext)> = Vec::new();
            let mut oracle_seen: std::collections::BTreeMap<u64, ClientIdState> =
                std::collections::BTreeMap::new();
            let mut next_even = 2u64;

            for step in 0usize..400 {
                let policy_allows = |addr: SocketAddr| -> bool {
                    match addr {
                        SocketAddr::V4(v4) => v4.ip().octets()[3] != 5,
                        SocketAddr::V6(_) => true,
                    }
                };
                let allow_v4 = (rng.next_u64() % 5) != 1;
                let allow_v6 = (rng.next_u64() % 5) != 1;
                let family_supported = |is_v4: bool| if is_v4 { allow_v4 } else { allow_v6 };

                match rng.next_u64() % 10 {
                    0..=3 => {
                        let cid = match rng.next_u64() % 7 {
                            0 => 0,
                            1 => next_even.saturating_add(1), // odd
                            2 if !oracle_seen.is_empty() => {
                                let idx = rng.next_u64() as usize % oracle_seen.len();
                                *oracle_seen.keys().nth(idx).unwrap()
                            }
                            _ => {
                                let c = next_even;
                                next_even += 2;
                                c
                            }
                        };
                        let target = match rng.next_u64() % 6 {
                            0 => AssignTarget::Uncompressed,
                            1..=3 => {
                                let p = peers_v4[rng.next_u64() as usize % peers_v4.len()];
                                let SocketAddr::V4(v4) = p else {
                                    unreachable!()
                                };
                                AssignTarget::V4(*v4.ip(), v4.port())
                            }
                            _ => {
                                let p = peers_v6[rng.next_u64() as usize % peers_v6.len()];
                                let SocketAddr::V6(v6) = p else {
                                    unreachable!()
                                };
                                AssignTarget::V6(*v6.ip(), v6.port())
                            }
                        };

                        let expected = if cid == 0
                            || (cid & 1) != 0
                            || oracle_seen.contains_key(&cid)
                            || oracle_seen.len() >= max_seen_ids
                        {
                            AssignOutcome::AbortStream
                        } else {
                            let req = match target {
                                AssignTarget::Uncompressed => {
                                    if oracle_active
                                        .iter()
                                        .any(|(_, k)| matches!(k, ActiveContext::Uncompressed))
                                    {
                                        None
                                    } else {
                                        Some(Ok(ActiveContext::Uncompressed))
                                    }
                                }
                                AssignTarget::V4(ip, port) => {
                                    let p = canonical_socket_addr(SocketAddr::V4(
                                        SocketAddrV4::new(ip, port),
                                    ));
                                    if initial_c0 == Some(p)
                                        || oracle_active
                                            .iter()
                                            .any(|(_, k)| *k == ActiveContext::Compressed(p))
                                    {
                                        None
                                    } else {
                                        Some(Ok(ActiveContext::Compressed(p)))
                                    }
                                }
                                AssignTarget::V6(ip, port) => {
                                    if ip.to_ipv4_mapped().is_some() {
                                        Some(Err(()))
                                    } else {
                                        let p = canonical_socket_addr(SocketAddr::V6(
                                            SocketAddrV6::new(ip, port, 0, 0),
                                        ));
                                        if initial_c0 == Some(p)
                                            || oracle_active
                                                .iter()
                                                .any(|(_, k)| *k == ActiveContext::Compressed(p))
                                        {
                                            None
                                        } else {
                                            Some(Ok(ActiveContext::Compressed(p)))
                                        }
                                    }
                                }
                            };
                            match req {
                                None => AssignOutcome::AbortStream,
                                Some(Err(())) => {
                                    oracle_seen.insert(cid, ClientIdState::ProxyRejected);
                                    AssignOutcome::CloseCapacityOrFamily(cid)
                                }
                                Some(Ok(kind)) => {
                                    if oracle_active.len() >= max_contexts {
                                        oracle_seen.insert(cid, ClientIdState::ProxyRejected);
                                        AssignOutcome::CloseCapacityOrFamily(cid)
                                    } else if let ActiveContext::Compressed(p) = kind {
                                        if !is_valid_unicast_udp_peer(p)
                                            || !family_supported(p.is_ipv4())
                                        {
                                            oracle_seen.insert(cid, ClientIdState::ProxyRejected);
                                            AssignOutcome::CloseCapacityOrFamily(cid)
                                        } else if !policy_allows(p) {
                                            oracle_seen.insert(cid, ClientIdState::ProxyRejected);
                                            AssignOutcome::ClosePolicy(cid)
                                        } else {
                                            oracle_seen.insert(cid, ClientIdState::Active);
                                            oracle_active.push((cid, kind));
                                            AssignOutcome::Ack(cid)
                                        }
                                    } else {
                                        oracle_seen.insert(cid, ClientIdState::Active);
                                        oracle_active.push((cid, kind));
                                        AssignOutcome::Ack(cid)
                                    }
                                }
                            }
                        };

                        let actual = table.on_compression_assign(
                            AssignInput {
                                context_id: cid,
                                target,
                            },
                            policy_allows,
                            family_supported,
                        );
                        assert_eq!(actual, expected, "seed={seed} step={step}");
                        let reply_cap = usize::from((rng.next_u64() & 1) == 1);
                        let after_cap = actual.with_reply_capacity(reply_cap);
                        if reply_cap == 0 && !matches!(actual, AssignOutcome::AbortStream) {
                            assert_eq!(after_cap, AssignOutcome::AbortStream);
                        } else {
                            assert_eq!(after_cap, actual);
                        }
                    }
                    4 | 5 => {
                        let cid = match rng.next_u64() % 5 {
                            0 => 0,
                            1 => 3,
                            2 if !oracle_seen.is_empty() => {
                                let idx = rng.next_u64() as usize % oracle_seen.len();
                                *oracle_seen.keys().nth(idx).unwrap()
                            }
                            _ => next_even + 4,
                        };
                        let expected = if cid == 0 || (cid & 1) != 0 {
                            CloseOutcome::AbortStream
                        } else if let Some(state) = oracle_seen.get_mut(&cid) {
                            if *state == ClientIdState::Active {
                                *state = ClientIdState::Closed;
                                oracle_active.retain(|(id, _)| *id != cid);
                                CloseOutcome::Closed
                            } else {
                                *state = ClientIdState::Closed;
                                CloseOutcome::AlreadyClosed
                            }
                        } else {
                            CloseOutcome::AbortStream
                        };
                        assert_eq!(
                            table.on_compression_close(cid),
                            expected,
                            "seed={seed} step={step}"
                        );
                    }
                    6 => {
                        assert_eq!(table.on_compression_ack(2), AckOutcome::AbortStream);
                    }
                    7 => {
                        let cid = match rng.next_u64() % 4 {
                            0 => 0,
                            1 if !oracle_active.is_empty() => {
                                oracle_active[rng.next_u64() as usize % oracle_active.len()].0
                            }
                            _ => 9998,
                        };
                        let payload_len = match rng.next_u64() % 3 {
                            0 => 0,
                            1 => 10,
                            _ => 12, // exceeds max_udp_payload=10
                        };
                        let payload = vec![0x77; payload_len];
                        let raw_peer = if (rng.next_u64() & 1) == 1 {
                            peers_v4[rng.next_u64() as usize % peers_v4.len()]
                        } else {
                            peers_v6[rng.next_u64() as usize % peers_v6.len()]
                        };
                        let actual = table.resolve_egress(
                            cid,
                            &payload,
                            10,
                            |buf| Some((raw_peer, buf)),
                            policy_allows,
                            family_supported,
                        );
                        if (cid == 0 && initial_c0.is_none())
                            || (payload_len > 10
                                && (cid == 0 || oracle_active.iter().any(|(id, _)| *id == cid)))
                        {
                            assert_eq!(actual, EgressDecision::AbortStream);
                        }
                    }
                    _ => {
                        let raw_peer = if (rng.next_u64() & 1) == 1 {
                            peers_v4[rng.next_u64() as usize % peers_v4.len()]
                        } else {
                            peers_v6[rng.next_u64() as usize % peers_v6.len()]
                        };
                        let peer = canonical_socket_addr(raw_peer);
                        let expected = if !is_valid_unicast_udp_peer(peer) || !policy_allows(peer) {
                            IngressDecision::DropPolicy
                        } else if initial_c0 == Some(peer) {
                            IngressDecision::ForwardCompressed { context_id: 0 }
                        } else if let Some((id, _)) = oracle_active
                            .iter()
                            .find(|(_, k)| *k == ActiveContext::Compressed(peer))
                        {
                            IngressDecision::ForwardCompressed { context_id: *id }
                        } else if let Some((id, _)) = oracle_active
                            .iter()
                            .find(|(_, k)| matches!(k, ActiveContext::Uncompressed))
                        {
                            IngressDecision::ForwardUncompressed {
                                context_id: *id,
                                peer,
                            }
                        } else {
                            IngressDecision::DropNoContext
                        };
                        assert_eq!(
                            table.resolve_ingress(raw_peer, policy_allows),
                            expected,
                            "seed={seed} step={step}"
                        );
                    }
                }

                // Structural invariants on every step.
                assert_eq!(table.active_len(), oracle_active.len());
                assert!(table.active_len() <= max_contexts);
                assert_eq!(table.seen_len(), oracle_seen.len());
                assert!(table.seen_len() <= max_seen_ids);
                let mut compressed_targets = std::collections::BTreeSet::new();
                for &(id, kind) in &oracle_active {
                    assert!(table.has_context(id));
                    assert!(table.is_context_active(id));
                    if let ActiveContext::Compressed(p) = kind {
                        assert!(compressed_targets.insert(p));
                    }
                }
            }
        }
    }
}
