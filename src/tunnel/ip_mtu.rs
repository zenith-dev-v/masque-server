//! Pure CONNECT-IP effective MTU, DPLPMTUD bounds, and ICMP PTB rate limiter.
//!
//! Kept free of external crate dependencies so Kani harnesses in
//! `verification/rust` can import and verify the production functions directly.

use std::time::{Duration, Instant};

/// Minimum allowed `quic.pmtud_max_probes` setting.
pub const MIN_PMTUD_MAX_PROBES: u8 = 1;
/// Maximum allowed `quic.pmtud_max_probes` setting.
pub const MAX_PMTUD_MAX_PROBES: u8 = 10;
/// Default `quic.pmtud_max_probes` setting aligned with RFC 8899 §5.1.2.
pub const DEFAULT_PMTUD_MAX_PROBES: u8 = 3;

/// Per-direction burst allowance for proxy-generated ICMP Packet Too Big errors.
pub const PTB_BURST_TOKENS: u32 = 8;
/// Token refill interval in milliseconds (10 tokens/sec sustained per direction).
pub const PTB_REFILL_INTERVAL_MS: u64 = 100;
/// Minimum IPv6 path MTU required by RFC 9484 §7.2 for QUIC DATAGRAM carriage.
pub const IPV6_MIN_TUNNEL_MTU: usize = 1280;
/// Lower bound on QUIC short-header packet overhead (1-byte header + max 4-byte
/// packet number + 16-byte AEAD tag, excluding variable DCID length), matching
/// `quiche::Connection::dgram_max_writable_len`.
pub const MIN_QUIC_PACKET_OVERHEAD: usize = 21;
/// Minimum RFC 9221 DATAGRAM frame overhead (1-byte frame type without length).
pub const MIN_QUIC_DGRAM_FRAME_OVERHEAD: usize = 1;
/// QUIC DATAGRAM framing overhead subtracted by quiche's `dgram_max_writable_len`
/// (1-byte frame type + 2-byte `MAX_DGRAM_OVERHEAD`).
pub const QUIC_DGRAM_FRAME_OVERHEAD: usize = 3;
/// Maximum seconds to wait for DPLPMTUD probing or migration revalidation
/// before aborting an IPv6 CONNECT-IP tunnel whose effective MTU stays below 1280.
pub const IPV6_PMTUD_PROBE_WAIT_SECS: u64 = 5;
/// Server-allocated RFC 9484 HTTP Datagram Context ID reserved for independent
/// migrated-path IPv6 MTU probes (odd varint per RFC 9484 §4 / RFC 9297).
pub const MIGRATED_PROBE_CONTEXT_ID: u64 = 0x21;
/// Minimum additional confirmation delay (in milliseconds) beyond QUIC's
/// theoretical PTO/time-loss threshold before slow-path probe verification.
pub const MIGRATED_PROBE_CONFIRM_FLOOR_MS: u64 = 25;
/// RFC 9000 baseline QUIC UDP datagram size permitted prior to independent
/// path MTU verification.
pub const QUIC_MIN_UDP_PAYLOAD_SIZE: usize = 1200;
/// Bounded recheck cadence (in microseconds) while a migrated-path probe sits
/// queued under congestion or send-queue backpressure.
pub const MIGRATED_PROBE_RECHECK_US: u64 = 25_000;
/// Extra zero-byte margin carried by migrated-path IPv6 probes to cover
/// `MAX_PKT_NUM_LEN - 1` (4-byte vs 1-byte short-header packet numbers),
/// ensuring `verified_outer_mtu` accommodates worst-case 4-byte PNs for
/// 1280-byte inner IPv6 packets.
pub const MIGRATED_PROBE_PN_MARGIN: usize = 3;

/// Path-level PMTU validation state distinguishing native `quiche` DPLPMTUD on
/// the initial path from server-created migrated paths that lack `Pmtud`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMtuValidation {
    /// DPLPMTUD discovery is disabled; rely directly on static configured MTU bounds.
    DiscoveryDisabled,
    /// Active path owns a native `quiche` `Pmtud` state machine (initial path).
    NativePmtud { confirmed: bool },
    /// Newly migrated path without native `Pmtud`; must prove >= 1280-byte delivery
    /// before admitting or keeping IPv6 tunnels.
    MigratedUnverified,
    /// Migrated path has independently verified delivery up to
    /// `verified_inner_mtu` and outer UDP wire length `verified_outer_mtu`.
    MigratedVerified {
        verified_inner_mtu: usize,
        verified_outer_mtu: usize,
    },
    /// Migrated path failed independent >= 1280-byte verification or timed out.
    MigratedFailed,
}

/// Outer QUIC UDP serialization limits for the primary `quic.send()` buffer and
/// its `BufferTooShort` fallback path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicWriteCaps {
    pub write_cap: usize,
    pub fallback_cap: usize,
}

/// Pure step outcome for evaluating an in-flight migrated-path IPv6 MTU probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigratedProbeOutcome {
    /// Waiting for ACK, loss detection, or probe confirmation window.
    Pending,
    /// Probe delivery confirmed at >= 1280-byte inner IP payload size.
    Verified,
    /// Probe loss detected with remaining probe attempts allowed.
    ProbeLost,
    /// Probe budget exhausted or overall verification deadline expired.
    Failed,
}

/// Deterministic inputs to [`evaluate_migrated_probe_step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigratedProbeEvalInput {
    pub attempts: u8,
    pub max_probes: u8,
    pub probe_wire_len: u64,
    pub in_flight_before_ub: u64,
    pub sent_after: u64,
    pub acked_since_before: u64,
    pub acked_since_send: u64,
    pub dgram_lost_increased: bool,
    pub path_lost_bytes_delta: u64,
    pub spurious_lost_increased: bool,
    pub pto_fired: bool,
    pub loss_window_elapsed: bool,
    pub quic_timeout_due: bool,
    pub probe_deadline_expired: bool,
}

/// Classification of whether an HTTP/3 native-DATAGRAM CONNECT-IP tunnel can
/// satisfy RFC 9484 §7.2's 1280-byte minimum IPv6 MTU requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6MtuStatus {
    /// Either native DATAGRAMs are not used for IPv6 or the active writable MTU
    /// is at least 1280 bytes.
    ConfirmedSufficient,
    /// DPLPMTUD probing or migration revalidation is still in progress and the
    /// transport/peer ceiling allows reaching at least 1280 bytes once a probe
    /// completes within the bounded deadline.
    Probing,
    /// The path cannot or did not reach an effective MTU of at least 1280 bytes.
    ConfirmedInsufficient,
}

#[inline]
const fn clamp_u64_to_usize(value: u64) -> usize {
    #[cfg(target_pointer_width = "64")]
    {
        value as usize
    }
    #[cfg(not(target_pointer_width = "64"))]
    if value > usize::MAX as u64 {
        usize::MAX
    } else {
        value as usize
    }
}

/// Compute the upper bound on inner IP packet size achievable over native HTTP/3
/// DATAGRAMs once DPLPMTUD finishes, given local and peer transport parameters.
///
/// Returns `None` if the peer did not advertise `max_datagram_frame_size`.
#[inline]
pub const fn max_probable_h3_ip_mtu(
    local_max_datagram_size: usize,
    peer_max_udp_payload_size: Option<u64>,
    peer_max_datagram_frame_size: Option<u64>,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(peer_frame_raw) = peer_max_datagram_frame_size else {
        return None;
    };
    let peer_frame = clamp_u64_to_usize(peer_frame_raw);
    let peer_udp = match peer_max_udp_payload_size {
        Some(limit) => clamp_u64_to_usize(limit),
        None => local_max_datagram_size,
    };
    let udp_ceiling = if local_max_datagram_size < peer_udp {
        local_max_datagram_size
    } else {
        peer_udp
    };
    let quic_payload_ceiling = udp_ceiling.saturating_sub(MIN_QUIC_PACKET_OVERHEAD);
    let dgram_frame_ceiling = if peer_frame < quic_payload_ceiling {
        peer_frame
    } else {
        quic_payload_ceiling
    };
    Some(
        dgram_frame_ceiling
            .saturating_sub(MIN_QUIC_DGRAM_FRAME_OVERHEAD)
            .saturating_sub(datagram_header_len),
    )
}

/// Classify whether a native HTTP/3 DATAGRAM IPv6 tunnel is sufficient, still
/// waiting on DPLPMTUD probing/migrated-path verification, or confirmed below
/// RFC 9484 §7.2's 1280-byte minimum MTU.
#[inline]
pub const fn classify_h3_ipv6_mtu(
    native_datagrams: bool,
    has_ipv6: bool,
    effective_mtu: Option<usize>,
    path_validation: PathMtuValidation,
    max_probable_mtu: Option<usize>,
    probe_deadline_expired: bool,
) -> Ipv6MtuStatus {
    if !native_datagrams || !has_ipv6 {
        return Ipv6MtuStatus::ConfirmedSufficient;
    }
    let ceiling_sufficient = match max_probable_mtu {
        Some(ceiling) => ceiling >= IPV6_MIN_TUNNEL_MTU,
        None => false,
    };
    let effective_sufficient = match effective_mtu {
        Some(mtu) => mtu >= IPV6_MIN_TUNNEL_MTU,
        None => false,
    };
    match path_validation {
        PathMtuValidation::DiscoveryDisabled => {
            if effective_sufficient {
                Ipv6MtuStatus::ConfirmedSufficient
            } else {
                Ipv6MtuStatus::ConfirmedInsufficient
            }
        }
        PathMtuValidation::NativePmtud { confirmed } => {
            if effective_sufficient {
                Ipv6MtuStatus::ConfirmedSufficient
            } else if !confirmed && !probe_deadline_expired && ceiling_sufficient {
                Ipv6MtuStatus::Probing
            } else {
                Ipv6MtuStatus::ConfirmedInsufficient
            }
        }
        PathMtuValidation::MigratedUnverified => {
            if !probe_deadline_expired && effective_sufficient && ceiling_sufficient {
                Ipv6MtuStatus::Probing
            } else {
                Ipv6MtuStatus::ConfirmedInsufficient
            }
        }
        PathMtuValidation::MigratedVerified {
            verified_inner_mtu,
            verified_outer_mtu,
        } => {
            if effective_sufficient
                && verified_inner_mtu >= IPV6_MIN_TUNNEL_MTU
                && verified_outer_mtu >= IPV6_MIN_TUNNEL_MTU
            {
                Ipv6MtuStatus::ConfirmedSufficient
            } else {
                Ipv6MtuStatus::ConfirmedInsufficient
            }
        }
        PathMtuValidation::MigratedFailed => Ipv6MtuStatus::ConfirmedInsufficient,
    }
}

/// Compute the loss-confirmation window (in milliseconds) after sending a
/// migrated-path probe before slow-path confirmation may conclude it was not dropped.
#[inline]
pub const fn migrated_probe_loss_window_ms(
    rtt_ms: u64,
    max_rtt_ms: u64,
    rttvar_ms: u64,
    max_ack_delay_ms: u64,
) -> u64 {
    let rttvar_four = rttvar_ms.saturating_mul(4);
    let rttvar_term = if rttvar_four < 1 { 1 } else { rttvar_four };
    let pto_ms = rtt_ms
        .saturating_add(rttvar_term)
        .saturating_add(max_ack_delay_ms);
    let max_rtt_eff = if max_rtt_ms > rtt_ms {
        max_rtt_ms
    } else {
        rtt_ms
    };
    let time_loss_two = max_rtt_eff.saturating_mul(2);
    let time_loss_ms = if time_loss_two < 1 { 1 } else { time_loss_two };
    let base = if pto_ms > time_loss_ms {
        pto_ms
    } else {
        time_loss_ms
    };
    base.saturating_add(MIGRATED_PROBE_CONFIRM_FLOOR_MS)
}

/// Evaluate one step of an in-flight migrated-path >= 1280-byte probe.
#[inline]
pub const fn evaluate_migrated_probe_step(input: MigratedProbeEvalInput) -> MigratedProbeOutcome {
    let probe_lost = input.dgram_lost_increased
        || (input.probe_wire_len > 0 && input.path_lost_bytes_delta >= input.probe_wire_len);
    if probe_lost {
        if !input.probe_deadline_expired && input.attempts < input.max_probes {
            return MigratedProbeOutcome::ProbeLost;
        }
        return MigratedProbeOutcome::Failed;
    }

    let fast_path_verified = !input.spurious_lost_increased
        && input.probe_wire_len > 0
        && input.acked_since_before >= input.probe_wire_len
        && input.acked_since_before > input.in_flight_before_ub.saturating_add(input.sent_after);
    if fast_path_verified {
        return MigratedProbeOutcome::Verified;
    }

    if input.probe_deadline_expired {
        return MigratedProbeOutcome::Failed;
    }

    if input.loss_window_elapsed && !input.quic_timeout_due {
        if !input.spurious_lost_increased
            && !input.pto_fired
            && input.probe_wire_len > 0
            && input.acked_since_send >= input.probe_wire_len
        {
            MigratedProbeOutcome::Verified
        } else if input.attempts < input.max_probes {
            MigratedProbeOutcome::ProbeLost
        } else {
            MigratedProbeOutcome::Failed
        }
    } else {
        MigratedProbeOutcome::Pending
    }
}

/// Return whether `value` is within the allowed `quic.pmtud_max_probes` range.
#[inline]
pub const fn validate_pmtud_max_probes(value: u8) -> bool {
    value >= MIN_PMTUD_MAX_PROBES && value <= MAX_PMTUD_MAX_PROBES
}

/// Decide whether an accepted `PeerMigrated` event should trigger QUIC PMTU
/// revalidation on the replacement active path.
#[inline]
pub const fn should_revalidate_pmtu_on_migration(
    discover_pmtu: bool,
    source_rebound: bool,
) -> bool {
    discover_pmtu && source_rebound
}

/// Compute the maximum inner IP packet size writable as one native HTTP/3
/// CONNECT-IP DATAGRAM frame from `dgram_max_writable_len` and framing length.
#[inline]
pub const fn effective_h3_ip_mtu(
    dgram_max_writable_len: Option<usize>,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(writable) = dgram_max_writable_len else {
        return None;
    };
    Some(writable.saturating_sub(datagram_header_len))
}

/// Compute the validated maximum inner IP packet size writable as one native
/// HTTP/3 CONNECT-IP DATAGRAM frame.
///
/// Constrains `quiche`'s `dgram_max_writable_len` (peer `max_datagram_frame_size`,
/// AEAD overhead, and current send limit — which may temporarily reflect an
/// unvalidated in-flight DPLPMTUD probe candidate) by the active path's
/// validated `PathStats::pmtu` minus short-header, DCID, AEAD, and DATAGRAM
/// framing overhead. Fails closed (`None`) if either bound is unavailable.
#[inline]
pub const fn validated_h3_ip_mtu(
    dgram_max_writable_len: Option<usize>,
    active_path_pmtu: Option<usize>,
    dcid_len: usize,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(writable) = dgram_max_writable_len else {
        return None;
    };
    let Some(path_pmtu) = active_path_pmtu else {
        return None;
    };
    let writable_inner = writable.saturating_sub(datagram_header_len);
    let path_overhead = MIN_QUIC_PACKET_OVERHEAD
        .saturating_add(dcid_len)
        .saturating_add(QUIC_DGRAM_FRAME_OVERHEAD)
        .saturating_add(datagram_header_len);
    let path_inner = path_pmtu.saturating_sub(path_overhead);
    if path_inner < writable_inner {
        Some(path_inner)
    } else {
        Some(writable_inner)
    }
}

/// Maximum QUIC DATAGRAM frame payload length that fits inside an outer UDP
/// packet capped at `outer_udp_cap` under worst-case short-header, DCID, AEAD,
/// and 2-byte DATAGRAM frame length overhead.
#[inline]
pub const fn max_dgram_payload_for_outer_udp_cap(outer_udp_cap: usize, dcid_len: usize) -> usize {
    outer_udp_cap.saturating_sub(
        MIN_QUIC_PACKET_OVERHEAD
            .saturating_add(dcid_len)
            .saturating_add(QUIC_DGRAM_FRAME_OVERHEAD),
    )
}

/// Outer UDP packet size cap for ordinary (non-probe) QUIC serialization on a
/// migrated path lacking native `quiche` PMTUD, or `None` when native PMTUD /
/// static configuration governs packet sizing.
#[inline]
pub const fn migrated_ordinary_outer_udp_cap(path_validation: PathMtuValidation) -> Option<usize> {
    match path_validation {
        PathMtuValidation::DiscoveryDisabled | PathMtuValidation::NativePmtud { .. } => None,
        PathMtuValidation::MigratedVerified {
            verified_outer_mtu, ..
        } => Some(verified_outer_mtu),
        PathMtuValidation::MigratedUnverified | PathMtuValidation::MigratedFailed => {
            Some(QUIC_MIN_UDP_PAYLOAD_SIZE)
        }
    }
}

/// The per-path counter is incremented once per serialized DATAGRAM frame.
/// Only the next ordinal can use the probe allowance. Earlier frames still
/// need the ordinary cap even if several of them fit into one QUIC packet.
#[inline]
pub const fn front_probe_cap(target: usize, sent: usize, outer: usize) -> Option<usize> {
    match target.checked_sub(sent) {
        Some(1) => Some(outer),
        _ => None,
    }
}

/// Outer UDP packet size cap applied to a single `quic.send()` call on
/// `path_validation`, temporarily raising the limit to `probe_outer` when an
/// independent >= 1280-byte migrated-path probe is first in the DATAGRAM queue.
#[inline]
pub const fn migrated_send_outer_udp_cap(
    path_validation: PathMtuValidation,
    front_probe_outer_len: Option<usize>,
) -> Option<usize> {
    let Some(ordinary_cap) = migrated_ordinary_outer_udp_cap(path_validation) else {
        return None;
    };
    match front_probe_outer_len {
        Some(probe_outer) => Some(if probe_outer > ordinary_cap {
            probe_outer
        } else {
            ordinary_cap
        }),
        None => Some(ordinary_cap),
    }
}

/// Compute primary `write_cap` and `BufferTooShort` `fallback_cap` for QUIC
/// UDP serialization so multi-DATAGRAM coalescing and fallback retries cannot
/// exceed the verified outer UDP size of a migrated path.
#[inline]
pub const fn effective_quic_write_caps(
    max_packet_size: usize,
    listener_max_datagram_size: usize,
    hard_max_datagram_size: usize,
    path_validation: PathMtuValidation,
    front_probe_outer_len: Option<usize>,
) -> QuicWriteCaps {
    let preferred_write = if max_packet_size > listener_max_datagram_size {
        max_packet_size
    } else {
        listener_max_datagram_size
    };
    let uncapped_write_cap = if preferred_write < hard_max_datagram_size {
        preferred_write
    } else {
        hard_max_datagram_size
    };
    let uncapped_fallback_cap = hard_max_datagram_size;
    match migrated_send_outer_udp_cap(path_validation, front_probe_outer_len) {
        Some(outer_cap) => QuicWriteCaps {
            write_cap: if uncapped_write_cap < outer_cap {
                uncapped_write_cap
            } else {
                outer_cap
            },
            fallback_cap: if uncapped_fallback_cap < outer_cap {
                uncapped_fallback_cap
            } else {
                outer_cap
            },
        },
        None => QuicWriteCaps {
            write_cap: uncapped_write_cap,
            fallback_cap: uncapped_fallback_cap,
        },
    }
}

/// Compute the validated maximum inner IP packet size permitted for forwarding
/// over an HTTP/3 CONNECT-IP tunnel, enforcing verified probe limits on
/// server-created migrated paths that lack native `quiche` PMTUD state.
#[inline]
pub const fn validated_forwarding_h3_ip_mtu(
    dgram_max_writable_len: Option<usize>,
    active_path_pmtu: Option<usize>,
    dcid_len: usize,
    datagram_header_len: usize,
    path_validation: PathMtuValidation,
) -> Option<usize> {
    let Some(base_mtu) = validated_h3_ip_mtu(
        dgram_max_writable_len,
        active_path_pmtu,
        dcid_len,
        datagram_header_len,
    ) else {
        return None;
    };
    match path_validation {
        PathMtuValidation::DiscoveryDisabled | PathMtuValidation::NativePmtud { .. } => {
            Some(base_mtu)
        }
        PathMtuValidation::MigratedVerified {
            verified_inner_mtu,
            verified_outer_mtu,
        } => {
            let outer_inner = max_dgram_payload_for_outer_udp_cap(verified_outer_mtu, dcid_len)
                .saturating_sub(datagram_header_len);
            let verified_cap = if verified_inner_mtu < outer_inner {
                verified_inner_mtu
            } else {
                outer_inner
            };
            if verified_cap < base_mtu {
                Some(verified_cap)
            } else {
                Some(base_mtu)
            }
        }
        PathMtuValidation::MigratedUnverified | PathMtuValidation::MigratedFailed => {
            let Some(path_pmtu) = active_path_pmtu else {
                return None;
            };
            let baseline_path_pmtu = if path_pmtu < QUIC_MIN_UDP_PAYLOAD_SIZE {
                path_pmtu
            } else {
                QUIC_MIN_UDP_PAYLOAD_SIZE
            };
            validated_h3_ip_mtu(
                dgram_max_writable_len,
                Some(baseline_path_pmtu),
                dcid_len,
                datagram_header_len,
            )
        }
    }
}

/// Advance a queued/pending probe recheck deadline strictly past `now_us` while
/// staying bounded by `hard_deadline_us`, returning `None` once expired.
#[inline]
pub const fn advance_probe_recheck_deadline_us(
    now_us: u64,
    next_recheck_us: u64,
    hard_deadline_us: u64,
    recheck_interval_us: u64,
) -> Option<u64> {
    if now_us >= hard_deadline_us {
        return None;
    }
    if next_recheck_us > now_us {
        if next_recheck_us < hard_deadline_us {
            Some(next_recheck_us)
        } else {
            Some(hard_deadline_us)
        }
    } else {
        let step = if recheck_interval_us < 1 {
            1
        } else {
            recheck_interval_us
        };
        let candidate = now_us.saturating_add(step);
        if candidate < hard_deadline_us {
            Some(candidate)
        } else {
            Some(hard_deadline_us)
        }
    }
}

/// Decide whether RFC 9484 §7.2 requires aborting an IPv6-capable CONNECT-IP
/// tunnel over native QUIC DATAGRAMs because the effective inner IP MTU is below 1280.
#[inline]
pub const fn should_abort_h3_ipv6_tunnel(
    native_datagrams: bool,
    has_ipv6: bool,
    effective_mtu: Option<usize>,
) -> bool {
    matches!(
        classify_h3_ipv6_mtu(
            native_datagrams,
            has_ipv6,
            effective_mtu,
            PathMtuValidation::DiscoveryDisabled,
            None,
            false,
        ),
        Ipv6MtuStatus::ConfirmedInsufficient
    )
}

/// Open-channel tracking for HTTP/2 CONNECT-IP response draining after request FIN.
///
/// Ensures both the control-reply queue and the accepted PTB queue drain to
/// completion before emitting response `END_STREAM`, while refusing to pull new
/// TUN return packets once `control_open` closes on client FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2IpDrainState {
    pub control_open: bool,
    pub ptb_open: bool,
}

impl H2IpDrainState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            control_open: true,
            ptb_open: true,
        }
    }

    #[inline]
    pub const fn is_finished(self) -> bool {
        !self.control_open && !self.ptb_open
    }

    #[inline]
    pub const fn accepts_tun_returns(self) -> bool {
        self.control_open
    }

    #[inline]
    pub const fn close_control(&mut self) {
        self.control_open = false;
    }

    #[inline]
    pub const fn close_ptb(&mut self) {
        self.ptb_open = false;
    }
}

impl Default for H2IpDrainState {
    fn default() -> Self {
        Self::new()
    }
}

/// Advance a pure token-bucket rate limiter by `elapsed_millis` and consume one
/// token if available, returning `(allowed, next_tokens, next_carry_millis)`.
#[inline]
pub const fn ptb_limiter_step(
    tokens: u32,
    carry_millis: u64,
    elapsed_millis: u64,
    burst: u32,
    refill_interval_ms: u64,
) -> (bool, u32, u64) {
    if burst == 0 {
        return (false, 0, 0);
    }
    if refill_interval_ms == 0 {
        return (true, burst - 1, 0);
    }
    let bounded_tokens = if tokens > burst { burst } else { tokens };
    let total_ms = carry_millis.saturating_add(elapsed_millis);
    let gained_u64 = total_ms / refill_interval_ms;
    let rem_ms = total_ms % refill_interval_ms;
    let gained = if gained_u64 > u32::MAX as u64 {
        u32::MAX
    } else {
        gained_u64 as u32
    };
    let replenished = bounded_tokens.saturating_add(gained);
    let (capped, next_carry) = if replenished >= burst {
        (burst, 0)
    } else {
        (replenished, rem_ms)
    };
    if capped > 0 {
        (true, capped - 1, next_carry)
    } else {
        (false, 0, next_carry)
    }
}

/// Per-tunnel, per-direction token bucket bounding generated ICMP PTB messages.
#[derive(Debug, Clone)]
pub(crate) struct PacketTooBigLimiter {
    tokens: u32,
    carry_millis: u64,
    last_update: Instant,
}

impl PacketTooBigLimiter {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: PTB_BURST_TOKENS,
            carry_millis: 0,
            last_update: now,
        }
    }

    pub(crate) fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_update);
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            self.last_update = self
                .last_update
                .checked_add(Duration::from_millis(elapsed_ms))
                .unwrap_or(now);
        }
        let (allowed, next_tokens, next_carry) = ptb_limiter_step(
            self.tokens,
            self.carry_millis,
            elapsed_ms,
            PTB_BURST_TOKENS,
            PTB_REFILL_INTERVAL_MS,
        );
        self.tokens = next_tokens;
        self.carry_millis = next_carry;
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_and_migration_helpers_respect_bounds() {
        assert!(!validate_pmtud_max_probes(0));
        assert!(validate_pmtud_max_probes(1));
        assert!(validate_pmtud_max_probes(DEFAULT_PMTUD_MAX_PROBES));
        assert!(validate_pmtud_max_probes(10));
        assert!(!validate_pmtud_max_probes(11));

        assert!(should_revalidate_pmtu_on_migration(true, true));
        assert!(!should_revalidate_pmtu_on_migration(false, true));
        assert!(!should_revalidate_pmtu_on_migration(true, false));

        assert_eq!(effective_h3_ip_mtu(None, 2), None);
        assert_eq!(effective_h3_ip_mtu(Some(1), 2), Some(0));
        assert_eq!(effective_h3_ip_mtu(Some(1300), 2), Some(1298));

        assert!(!should_abort_h3_ipv6_tunnel(false, true, None));
        assert!(!should_abort_h3_ipv6_tunnel(false, true, Some(1200)));
        assert!(!should_abort_h3_ipv6_tunnel(true, false, None));
        assert!(!should_abort_h3_ipv6_tunnel(true, false, Some(1200)));
        assert!(should_abort_h3_ipv6_tunnel(true, true, None));
        assert!(should_abort_h3_ipv6_tunnel(true, true, Some(1279)));
        assert!(!should_abort_h3_ipv6_tunnel(true, true, Some(1280)));
        assert!(!should_abort_h3_ipv6_tunnel(true, true, Some(1350)));

        let mut drain_a = H2IpDrainState::new();
        assert!(!drain_a.is_finished() && drain_a.accepts_tun_returns());
        drain_a.close_control();
        assert!(!drain_a.is_finished() && !drain_a.accepts_tun_returns());
        drain_a.close_ptb();
        assert!(drain_a.is_finished() && !drain_a.accepts_tun_returns());

        let mut drain_b = H2IpDrainState::default();
        drain_b.close_ptb();
        assert!(!drain_b.is_finished() && drain_b.accepts_tun_returns());
        drain_b.close_control();
        assert!(drain_b.is_finished() && !drain_b.accepts_tun_returns());
    }

    #[test]
    fn ptb_limiter_enforces_burst_sub_ms_preservation_and_saturation() {
        let start = Instant::now();
        let mut limiter = PacketTooBigLimiter::new(start);

        for _ in 0..PTB_BURST_TOKENS {
            assert!(limiter.try_take(start));
        }
        assert!(!limiter.try_take(start));

        // Sub-millisecond calls must not drop accumulated progress toward the next ms.
        for step in 1..=200 {
            let t = start + Duration::from_micros(step * 500);
            let allowed = limiter.try_take(t);
            if step == 200 {
                assert!(allowed, "100ms elapsed should refill one token");
            } else {
                assert!(!allowed);
            }
        }

        // Pure helper saturates without panicking at u64::MAX.
        assert_eq!(
            ptb_limiter_step(0, 99, u64::MAX, PTB_BURST_TOKENS, PTB_REFILL_INTERVAL_MS),
            (true, PTB_BURST_TOKENS - 1, 0)
        );
    }

    #[test]
    fn ipv6_pmtud_ceiling_and_three_state_classification_cover_all_transitions() {
        assert_eq!(max_probable_h3_ip_mtu(1450, Some(1450), None, 2), None);
        assert_eq!(
            max_probable_h3_ip_mtu(1200, Some(1450), Some(65_535), 2),
            Some(1200 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1350, Some(1350), Some(1350), 2),
            Some(1350 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, Some(u64::MAX), Some(u64::MAX), 2),
            Some(1450 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, Some(1250), Some(1400), 2),
            Some(1250 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, None, Some(1281), 2),
            Some(1281 - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );

        let high_ceiling = max_probable_h3_ip_mtu(1450, Some(1450), Some(65_535), 2);
        let low_ceiling = max_probable_h3_ip_mtu(1200, Some(1450), Some(65_535), 2);
        assert!(high_ceiling.unwrap() >= IPV6_MIN_TUNNEL_MTU);
        assert!(low_ceiling.unwrap() < IPV6_MIN_TUNNEL_MTU);

        // Non-native-datagram or IPv4-only tunnels are always sufficient.
        assert_eq!(
            classify_h3_ipv6_mtu(
                false,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: false },
                low_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedSufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                false,
                Some(1154),
                PathMtuValidation::MigratedUnverified,
                low_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedSufficient
        );

        // Migrated path without verification NEVER reaches ConfirmedSufficient even if effective_mtu >= 1280.
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedUnverified,
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::Probing
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedUnverified,
                high_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedUnverified,
                low_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::MigratedUnverified,
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        // Once independently verified at 1280 inner / 1326 outer, MigratedVerified reaches
        // ConfirmedSufficient (when effective_mtu >= 1280).
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: 1326,
                },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedSufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU - 1,
                    verified_outer_mtu: 1326,
                },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: IPV6_MIN_TUNNEL_MTU - 1,
                },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: 1326,
                },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        // Forwarding MTU on MigratedVerified { 1280, 1326 } must clamp 1404 down to verified 1280,
        // and tight verified_outer_mtu (e.g. 1325 -> 1279 inner for 20B DCID) must clamp further,
        // while MigratedUnverified/MigratedFailed stay clamped at the 1200-byte baseline (1154).
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1406),
                Some(1450),
                20,
                2,
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: 1326,
                },
            ),
            Some(IPV6_MIN_TUNNEL_MTU)
        );
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1406),
                Some(1450),
                20,
                2,
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: 1325,
                },
            ),
            Some(1279)
        );
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1200),
                Some(1450),
                20,
                2,
                PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                    verified_outer_mtu: 1326,
                },
            ),
            Some(1198)
        );
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1406),
                Some(1450),
                20,
                2,
                PathMtuValidation::MigratedUnverified,
            ),
            Some(1154)
        );
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1406),
                Some(1450),
                20,
                2,
                PathMtuValidation::MigratedFailed,
            ),
            Some(1154)
        );
        assert_eq!(
            validated_forwarding_h3_ip_mtu(
                Some(1406),
                Some(1450),
                20,
                2,
                PathMtuValidation::NativePmtud { confirmed: true },
            ),
            Some(1404)
        );
        // MigratedFailed always aborts regardless of effective_mtu or ceiling.
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1404),
                PathMtuValidation::MigratedFailed,
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Transient 1200-byte probing window on NativePmtud with sufficient ceiling waits in Probing.
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::Probing
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                None,
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::Probing
        );

        // Confirmed < 1280, disabled discovery, expired probe deadline, or narrow ceiling aborts.
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: true },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::DiscoveryDisabled,
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: false },
                low_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                Some(1154),
                PathMtuValidation::NativePmtud { confirmed: false },
                None,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Unvalidated in-flight probe candidate (e.g. dgram_writable=1406) must be clamped by
        // active_path_pmtu=1200 (yields 1154) and stay Probing or abort when confirmed/expired.
        let candidate_clamped = validated_h3_ip_mtu(Some(1406), Some(1200), 20, 2);
        assert_eq!(candidate_clamped, Some(1154));
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::Probing
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                PathMtuValidation::NativePmtud { confirmed: true },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Once active_path_pmtu confirms 1450 on NativePmtud, validated_h3_ip_mtu yields 1404 -> ConfirmedSufficient.
        let validated_1450 = validated_h3_ip_mtu(Some(1406), Some(1450), 20, 2);
        assert_eq!(validated_1450, Some(1404));
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                validated_1450,
                PathMtuValidation::NativePmtud { confirmed: false },
                high_ceiling,
                true,
            ),
            Ipv6MtuStatus::ConfirmedSufficient
        );

        // Peer DATAGRAM limit still constrains the result even when active_path_pmtu is large.
        let peer_limited = validated_h3_ip_mtu(Some(1200), Some(1450), 20, 2);
        assert_eq!(peer_limited, Some(1198));
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                peer_limited,
                PathMtuValidation::NativePmtud { confirmed: true },
                high_ceiling,
                false,
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Missing active_path_pmtu or dgram_max_writable_len fails closed (None).
        assert_eq!(validated_h3_ip_mtu(Some(1406), None, 20, 2), None);
        assert_eq!(validated_h3_ip_mtu(None, Some(1450), 20, 2), None);
    }

    #[test]
    fn migrated_probe_evaluator_covers_loss_fast_path_and_slow_path() {
        assert_eq!(
            migrated_probe_loss_window_ms(10, 20, 2, 25),
            43 + MIGRATED_PROBE_CONFIRM_FLOOR_MS
        );
        assert_eq!(
            migrated_probe_loss_window_ms(0, 0, 0, 0),
            1 + MIGRATED_PROBE_CONFIRM_FLOOR_MS
        );

        let base = MigratedProbeEvalInput {
            attempts: 1,
            max_probes: 2,
            probe_wire_len: 1326,
            in_flight_before_ub: 200,
            sent_after: 40,
            acked_since_before: 0,
            acked_since_send: 0,
            dgram_lost_increased: false,
            path_lost_bytes_delta: 0,
            spurious_lost_increased: false,
            pto_fired: false,
            loss_window_elapsed: false,
            quic_timeout_due: false,
            probe_deadline_expired: false,
        };

        assert_eq!(
            evaluate_migrated_probe_step(base),
            MigratedProbeOutcome::Pending
        );

        // Probe lost triggers retry while attempts < max_probes, else Failed.
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                dgram_lost_increased: true,
                ..base
            }),
            MigratedProbeOutcome::ProbeLost
        );
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                path_lost_bytes_delta: 1326,
                attempts: 2,
                ..base
            }),
            MigratedProbeOutcome::Failed
        );

        // Pigeonhole fast-path confirms when acked bytes exceed prior in-flight + later sent.
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                acked_since_before: 1326 + 200 + 41,
                acked_since_send: 1326 + 41,
                ..base
            }),
            MigratedProbeOutcome::Verified
        );

        // Spurious loss blocks fast-path confirmation.
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                acked_since_before: 1326 + 200 + 41,
                acked_since_send: 1326 + 41,
                spurious_lost_increased: true,
                ..base
            }),
            MigratedProbeOutcome::Pending
        );

        // Slow-path requires loss_window_elapsed && !quic_timeout_due && !pto_fired && !spurious && acked_since_send >= probe_wire_len.
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                acked_since_send: 1326,
                loss_window_elapsed: true,
                quic_timeout_due: true,
                ..base
            }),
            MigratedProbeOutcome::Pending
        );
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                acked_since_send: 1326,
                loss_window_elapsed: true,
                pto_fired: true,
                ..base
            }),
            MigratedProbeOutcome::ProbeLost
        );
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                acked_since_send: 1326,
                loss_window_elapsed: true,
                ..base
            }),
            MigratedProbeOutcome::Verified
        );

        // Expired deadline always fails unless fast-path already proved ACK (even when loss coincides).
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                probe_deadline_expired: true,
                ..base
            }),
            MigratedProbeOutcome::Failed
        );
        assert_eq!(
            evaluate_migrated_probe_step(MigratedProbeEvalInput {
                dgram_lost_increased: true,
                probe_deadline_expired: true,
                ..base
            }),
            MigratedProbeOutcome::Failed
        );

        // Recheck timer progression advances strictly past now, clamps to hard deadline, and ends on expiry.
        assert_eq!(
            advance_probe_recheck_deadline_us(25_000, 25_000, 5_000_000, MIGRATED_PROBE_RECHECK_US),
            Some(50_000)
        );
        assert_eq!(
            advance_probe_recheck_deadline_us(20_000, 30_000, 5_000_000, MIGRATED_PROBE_RECHECK_US),
            Some(30_000)
        );
        assert_eq!(
            advance_probe_recheck_deadline_us(
                4_990_000,
                4_990_000,
                5_000_000,
                MIGRATED_PROBE_RECHECK_US
            ),
            Some(5_000_000)
        );
        assert_eq!(
            advance_probe_recheck_deadline_us(
                5_000_000,
                4_990_000,
                5_000_000,
                MIGRATED_PROBE_RECHECK_US
            ),
            None
        );
        assert_eq!(
            advance_probe_recheck_deadline_us(u64::MAX - 10, u64::MAX - 10, u64::MAX, 100),
            Some(u64::MAX)
        );
    }

    #[test]
    fn migrated_outer_udp_write_caps_cover_all_states_probes_and_fallbacks() {
        const HARD_MAX: usize = 65_535;
        assert_eq!(max_dgram_payload_for_outer_udp_cap(1326, 20), 1282);
        assert_eq!(max_dgram_payload_for_outer_udp_cap(1200, 16), 1160);

        // Initial path / discovery disabled impose no migrated outer UDP override.
        for validation in [
            PathMtuValidation::DiscoveryDisabled,
            PathMtuValidation::NativePmtud { confirmed: false },
            PathMtuValidation::NativePmtud { confirmed: true },
        ] {
            assert_eq!(migrated_ordinary_outer_udp_cap(validation), None);
            assert_eq!(migrated_send_outer_udp_cap(validation, Some(1330)), None);
            assert_eq!(
                effective_quic_write_caps(1450, 1450, HARD_MAX, validation, None),
                QuicWriteCaps {
                    write_cap: 1450,
                    fallback_cap: HARD_MAX,
                }
            );
            assert_eq!(
                effective_quic_write_caps(1200, 1450, HARD_MAX, validation, Some(1330)),
                QuicWriteCaps {
                    write_cap: 1450,
                    fallback_cap: HARD_MAX,
                }
            );
        }

        // MigratedUnverified & MigratedFailed clamp both write_cap and BufferTooShort fallback_cap
        // to QUIC's 1200-byte baseline unless a queued probe needs probe_outer_cap.
        for validation in [
            PathMtuValidation::MigratedUnverified,
            PathMtuValidation::MigratedFailed,
        ] {
            assert_eq!(
                migrated_ordinary_outer_udp_cap(validation),
                Some(QUIC_MIN_UDP_PAYLOAD_SIZE)
            );
            assert_eq!(
                effective_quic_write_caps(1450, 1450, HARD_MAX, validation, None),
                QuicWriteCaps {
                    write_cap: 1200,
                    fallback_cap: 1200,
                }
            );
            // Even when path_stats max_packet_size is 1000 (< 1200), fallback_cap never exceeds 1200.
            assert_eq!(
                effective_quic_write_caps(1000, 1000, HARD_MAX, validation, None),
                QuicWriteCaps {
                    write_cap: 1000,
                    fallback_cap: 1200,
                }
            );
            // Active queued probe raises both caps just enough to fit the probe without truncating to 1200.
            assert_eq!(
                effective_quic_write_caps(1450, 1450, HARD_MAX, validation, Some(1329)),
                QuicWriteCaps {
                    write_cap: 1329,
                    fallback_cap: 1329,
                }
            );
        }

        // MigratedVerified { 1280, 1328 } bounds both primary & fallback caps at 1328 instead of 1450/65535.
        let verified = PathMtuValidation::MigratedVerified {
            verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
            verified_outer_mtu: 1328,
        };
        assert_eq!(migrated_ordinary_outer_udp_cap(verified), Some(1328));
        assert_eq!(
            effective_quic_write_caps(1450, 1450, HARD_MAX, verified, None),
            QuicWriteCaps {
                write_cap: 1328,
                fallback_cap: 1328,
            }
        );
        assert_eq!(
            effective_quic_write_caps(1000, 1000, HARD_MAX, verified, None),
            QuicWriteCaps {
                write_cap: 1000,
                fallback_cap: 1328,
            }
        );
        assert_eq!(
            effective_quic_write_caps(1450, 1450, HARD_MAX, verified, Some(1330)),
            QuicWriteCaps {
                write_cap: 1330,
                fallback_cap: 1330,
            }
        );
    }

    #[test]
    fn dst_dplpmtud_migrated_probe_write_caps_and_ptb_64_seeds() {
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

        const HARD_MAX: usize = 65_535;
        let default_caps = [1000usize, 1200, 1328, 1450, 1500];
        let dcid_lens = [8usize, 16, 20];
        let hdr_lens = [2usize, 3, 4];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x1d4e_92b3_a7c5_60f1);
            let max_probes = 1 + (rng.next_u64() as u8 % MAX_PMTUD_MAX_PROBES);
            assert!(validate_pmtud_max_probes(max_probes));
            let hard_us = IPV6_PMTUD_PROBE_WAIT_SECS * 1_000_000;
            let mut validation = PathMtuValidation::DiscoveryDisabled;
            let mut attempts = 0u8;
            let mut now_us = 0u64;
            let mut recheck_us = MIGRATED_PROBE_RECHECK_US;
            let mut started_us = 0u64;

            // PTB token bucket accounting state.
            let mut tokens = PTB_BURST_TOKENS;
            let mut carry_ms = 0u64;
            let mut ptb_now_ms = 0u64;
            let mut ptb_granted = 0u64;

            for step in 0usize..250 {
                // Random time jump (0, sub-interval, normal, or multi-second).
                let delta_ms = match rng.next_u64() % 5 {
                    0 => 0,
                    1 => 1 + (rng.next_u64() % 20),
                    2 => 20 + (rng.next_u64() % 250),
                    3 => 500 + (rng.next_u64() % 3000),
                    _ => rng.next_u64() % 100,
                };
                ptb_now_ms = ptb_now_ms.saturating_add(delta_ms);
                let (allowed, next_tokens, next_carry) = ptb_limiter_step(
                    tokens,
                    carry_ms,
                    delta_ms,
                    PTB_BURST_TOKENS,
                    PTB_REFILL_INTERVAL_MS,
                );
                tokens = next_tokens;
                carry_ms = next_carry;
                if allowed {
                    ptb_granted += 1;
                }
                assert!(tokens <= PTB_BURST_TOKENS, "seed={seed} step={step}");
                assert!(carry_ms < PTB_REFILL_INTERVAL_MS, "seed={seed} step={step}");
                assert!(
                    ptb_granted
                        <= u64::from(PTB_BURST_TOKENS) + ptb_now_ms / PTB_REFILL_INTERVAL_MS,
                    "seed={seed} step={step}"
                );

                // Randomly trigger migration or advance probe state.
                if rng.next_u64() % 17 == 1 {
                    let migrate_mode = rng.next_u64() % 4;
                    validation = match migrate_mode {
                        0 => PathMtuValidation::NativePmtud {
                            confirmed: (rng.next_u64() & 1) == 1,
                        },
                        1 => PathMtuValidation::DiscoveryDisabled,
                        _ => {
                            attempts = 1;
                            started_us = now_us;
                            recheck_us = now_us.saturating_add(MIGRATED_PROBE_RECHECK_US);
                            PathMtuValidation::MigratedUnverified
                        }
                    };
                }

                let default_cap = default_caps[rng.next_u64() as usize % default_caps.len()];
                let dcid_len = dcid_lens[rng.next_u64() as usize % dcid_lens.len()];
                let hdr_len = hdr_lens[rng.next_u64() as usize % hdr_lens.len()];
                let dgram_max = match rng.next_u64() % 4 {
                    0 => None,
                    1 => Some(1150),
                    2 => Some(1282),
                    _ => Some(1400),
                };
                let front_probe = if matches!(validation, PathMtuValidation::MigratedUnverified)
                    && (rng.next_u64() & 3) == 0
                {
                    Some(1320 + (rng.next_u64() as usize % 30))
                } else {
                    None
                };

                let caps = effective_quic_write_caps(
                    default_cap,
                    default_cap,
                    HARD_MAX,
                    validation,
                    front_probe,
                );
                match validation {
                    PathMtuValidation::MigratedUnverified | PathMtuValidation::MigratedFailed => {
                        if let Some(probe_cap) = front_probe {
                            assert!(
                                caps.write_cap
                                    <= probe_cap.max(QUIC_MIN_UDP_PAYLOAD_SIZE).min(default_cap),
                                "seed={seed} step={step}"
                            );
                            assert!(
                                caps.fallback_cap <= probe_cap.max(QUIC_MIN_UDP_PAYLOAD_SIZE),
                                "seed={seed} step={step}"
                            );
                        } else {
                            assert!(
                                caps.write_cap <= QUIC_MIN_UDP_PAYLOAD_SIZE.min(default_cap),
                                "seed={seed} step={step}"
                            );
                            assert!(
                                caps.fallback_cap <= QUIC_MIN_UDP_PAYLOAD_SIZE,
                                "seed={seed} step={step}"
                            );
                        }
                    }
                    PathMtuValidation::MigratedVerified {
                        verified_outer_mtu, ..
                    } => {
                        assert!(
                            caps.write_cap <= verified_outer_mtu.min(default_cap),
                            "seed={seed} step={step}"
                        );
                        assert!(
                            caps.fallback_cap <= verified_outer_mtu,
                            "seed={seed} step={step}"
                        );
                    }
                    PathMtuValidation::DiscoveryDisabled
                    | PathMtuValidation::NativePmtud { .. } => {}
                }

                // Verify forwarding MTU never exceeds verified/baseline bounds.
                let fwd = validated_forwarding_h3_ip_mtu(
                    dgram_max,
                    Some(default_cap),
                    dcid_len,
                    hdr_len,
                    validation,
                );
                if let Some(mtu) = fwd {
                    match validation {
                        PathMtuValidation::MigratedVerified {
                            verified_inner_mtu,
                            verified_outer_mtu,
                        } => {
                            let outer_inner =
                                max_dgram_payload_for_outer_udp_cap(verified_outer_mtu, dcid_len)
                                    .saturating_sub(hdr_len);
                            assert!(
                                mtu <= verified_inner_mtu.min(outer_inner),
                                "seed={seed} step={step}"
                            );
                        }
                        PathMtuValidation::MigratedUnverified
                        | PathMtuValidation::MigratedFailed => {
                            let baseline_inner = max_dgram_payload_for_outer_udp_cap(
                                default_cap.min(QUIC_MIN_UDP_PAYLOAD_SIZE),
                                dcid_len,
                            )
                            .saturating_sub(hdr_len);
                            assert!(mtu <= baseline_inner, "seed={seed} step={step}");
                        }
                        PathMtuValidation::DiscoveryDisabled
                        | PathMtuValidation::NativePmtud { .. } => {}
                    }
                }

                // Check 3-state IPv6 classification invariants.
                let status =
                    classify_h3_ipv6_mtu(true, true, Some(1400), validation, Some(1400), false);
                match validation {
                    PathMtuValidation::MigratedUnverified => {
                        assert_ne!(
                            status,
                            Ipv6MtuStatus::ConfirmedSufficient,
                            "unverified migrated path must never classify ConfirmedSufficient"
                        );
                    }
                    PathMtuValidation::MigratedFailed => {
                        assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
                        assert!(should_abort_h3_ipv6_tunnel(true, true, Some(1199)));
                    }
                    _ => {}
                }

                // Drive migrated probe step and recheck deadline progression.
                if matches!(validation, PathMtuValidation::MigratedUnverified) {
                    let step_us = 5_000 + (rng.next_u64() % 1_200_000);
                    now_us = now_us.saturating_add(step_us);
                    let elapsed_us = now_us.saturating_sub(started_us);
                    let cur_rel_us = recheck_us.saturating_sub(started_us);
                    match advance_probe_recheck_deadline_us(
                        elapsed_us,
                        cur_rel_us,
                        hard_us,
                        MIGRATED_PROBE_RECHECK_US,
                    ) {
                        Some(next_rel_us) => {
                            assert!(elapsed_us < next_rel_us && next_rel_us <= hard_us);
                            recheck_us = started_us.saturating_add(next_rel_us);
                        }
                        None => {
                            assert!(elapsed_us >= hard_us);
                        }
                    }

                    let loss_window_ms = migrated_probe_loss_window_ms(
                        10 + (rng.next_u64() % 80),
                        20 + (rng.next_u64() % 150),
                        5 + (rng.next_u64() % 40),
                        25,
                    );
                    assert!(loss_window_ms >= MIGRATED_PROBE_CONFIRM_FLOOR_MS);

                    let probe_wire_len = 1320u64 + (rng.next_u64() % 30);
                    let probe_deadline_expired = elapsed_us >= hard_us;
                    let outcome = evaluate_migrated_probe_step(MigratedProbeEvalInput {
                        attempts,
                        max_probes,
                        probe_wire_len,
                        in_flight_before_ub: rng.next_u64() % 2000,
                        sent_after: rng.next_u64() % 500,
                        acked_since_before: rng.next_u64() % 3000,
                        acked_since_send: rng.next_u64() % 3000,
                        dgram_lost_increased: (rng.next_u64() % 5) == 1,
                        path_lost_bytes_delta: if (rng.next_u64() % 5) == 1 {
                            probe_wire_len
                        } else {
                            0
                        },
                        spurious_lost_increased: (rng.next_u64() % 7) == 1,
                        pto_fired: (rng.next_u64() % 6) == 1,
                        loss_window_elapsed: delta_ms >= loss_window_ms,
                        quic_timeout_due: (rng.next_u64() % 6) == 1,
                        probe_deadline_expired,
                    });
                    match outcome {
                        MigratedProbeOutcome::Verified => {
                            validation = PathMtuValidation::MigratedVerified {
                                verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                                verified_outer_mtu: probe_wire_len as usize,
                            };
                        }
                        MigratedProbeOutcome::Failed => {
                            validation = PathMtuValidation::MigratedFailed;
                        }
                        MigratedProbeOutcome::ProbeLost => {
                            if attempts >= max_probes {
                                validation = PathMtuValidation::MigratedFailed;
                            } else {
                                attempts += 1;
                            }
                        }
                        MigratedProbeOutcome::Pending => {}
                    }
                }
            }
        }
    }
}
