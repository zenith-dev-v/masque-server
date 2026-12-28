// Independent QUIC DATAGRAM probe tracker for server-created migrated paths.
//
// In quiche 0.30.1, only the initial path created during handshake attaches a
// `Pmtud` state machine; replacement paths created via `create_path_on_server`
// leave `pmtud == None` and report `recovery.max_datagram_size()` as
// `PathStats::pmtu`. Before an unverified migrated path may admit or keep an
// IPv6 CONNECT-IP tunnel under RFC 9484 §7.2, this tracker sends a bounded
// unreliable >= 1280-byte QUIC DATAGRAM carrying a reserved odd Context ID so
// its delivery or loss is established independently of Path 0.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::connection::ServerQuic;
use crate::tunnel::ip_mtu::{
    IPV6_MIN_TUNNEL_MTU, MIGRATED_PROBE_CONTEXT_ID, MIGRATED_PROBE_PN_MARGIN,
    MIGRATED_PROBE_RECHECK_US, MIN_QUIC_PACKET_OVERHEAD, MigratedProbeEvalInput,
    MigratedProbeOutcome, PathMtuValidation, QUIC_DGRAM_FRAME_OVERHEAD, QUIC_MIN_UDP_PAYLOAD_SIZE,
    advance_probe_recheck_deadline_us, evaluate_migrated_probe_step,
    max_dgram_payload_for_outer_udp_cap, migrated_probe_loss_window_ms,
};

pub(crate) type PathTuple = (SocketAddr, SocketAddr);

const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigratedValidationState {
    Unverified,
    Verified {
        verified_inner_mtu: usize,
        verified_outer_mtu: usize,
    },
    Failed,
}

impl MigratedValidationState {
    #[inline]
    pub(crate) const fn into_path_validation(self) -> PathMtuValidation {
        match self {
            Self::Unverified => PathMtuValidation::MigratedUnverified,
            Self::Verified {
                verified_inner_mtu,
                verified_outer_mtu,
            } => PathMtuValidation::MigratedVerified {
                verified_inner_mtu,
                verified_outer_mtu,
            },
            Self::Failed => PathMtuValidation::MigratedFailed,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProbePreSendSnapshot {
    conn_sent_bytes: u64,
    conn_acked_bytes: u64,
    conn_lost_bytes: u64,
}

#[derive(Debug, Default)]
enum State {
    #[default]
    None,
    Unverified {
        path: PathTuple,
    },
    Queued {
        path: PathTuple,
        stream_id: u64,
        attempts: u8,
        started_at: Instant,
        next_recheck_at: Instant,
        target_dgram_sent: usize,
        probe_payload_len: usize,
        probe_outer_cap: usize,
        probe_inner_mtu: usize,
    },
    InFlight {
        path: PathTuple,
        stream_id: u64,
        attempts: u8,
        started_at: Instant,
        sent_at: Instant,
        next_recheck_at: Instant,
        loss_window: Duration,
        probe_wire_len: u64,
        probe_inner_mtu: usize,
        sent_bytes_before: u64,
        sent_bytes_with_probe: u64,
        acked_bytes_before: u64,
        acked_bytes_at_send: u64,
        lost_bytes_before: u64,
        spurious_lost_at_send: usize,
        dgram_lost_at_send: usize,
        path_lost_bytes_at_send: u64,
        pto_count_at_send: usize,
    },
    Verified {
        path: PathTuple,
        verified_inner_mtu: usize,
        verified_outer_mtu: usize,
    },
    Failed {
        path: PathTuple,
    },
}

/// Per-connection verification state for non-initial active QUIC paths.
#[derive(Debug, Default)]
pub(crate) struct MigratedPathProbe {
    state: State,
}

#[inline]
pub(crate) fn active_path_tuple(quic: &ServerQuic) -> Option<PathTuple> {
    quic.path_stats()
        .find(|p| p.active)
        .map(|p| (p.local_addr, p.peer_addr))
}

/// Encode an RFC 9297/9484 HTTP Datagram payload carrying `MIGRATED_PROBE_CONTEXT_ID`
/// and `IPV6_MIN_TUNNEL_MTU` (1280) zero bytes (plus up to `MIGRATED_PROBE_PN_MARGIN`
/// bytes when `max_writable` allows) for `stream_id`.
///
/// The resulting QUIC DATAGRAM wire size covers a minimum 1280-byte inner IPv6
/// CONNECT-IP packet under up to 4-byte short-header packet numbers while unknown
/// Context ID `0x21` is ignored by compliant clients without affecting tunnel data.
pub(crate) fn build_migrated_ipv6_mtu_probe(
    stream_id: u64,
    max_writable: Option<usize>,
) -> Option<Vec<u8>> {
    if !stream_id.is_multiple_of(4) {
        return None;
    }
    let qsid = stream_id / 4;
    if qsid > masque_wire::datagram::MAX_QUARTER_STREAM_ID {
        return None;
    }
    let qsid_len = masque_wire::varint::encoded_len(qsid).ok()?;
    let ctx_len = masque_wire::varint::encoded_len(MIGRATED_PROBE_CONTEXT_ID).ok()?;
    let header_len = qsid_len + ctx_len;
    let extra = match max_writable {
        Some(writable) => writable
            .saturating_sub(header_len + IPV6_MIN_TUNNEL_MTU)
            .min(MIGRATED_PROBE_PN_MARGIN),
        None => MIGRATED_PROBE_PN_MARGIN,
    };
    let mut payload = Vec::with_capacity(header_len + IPV6_MIN_TUNNEL_MTU + extra);
    masque_wire::varint::encode_to_vec(qsid, &mut payload).ok()?;
    masque_wire::varint::encode_to_vec(MIGRATED_PROBE_CONTEXT_ID, &mut payload).ok()?;
    payload.resize(payload.len() + IPV6_MIN_TUNNEL_MTU + extra, 0);
    Some(payload)
}

fn duration_ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn duration_us_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn advance_recheck_instant(
    started_at: Instant,
    probe_timeout: Duration,
    current_recheck: Instant,
    now: Instant,
) -> Option<Instant> {
    let hard_deadline = started_at + probe_timeout;
    if now >= hard_deadline {
        return None;
    }
    let now_us = duration_us_u64(now.saturating_duration_since(started_at));
    let cur_us = duration_us_u64(current_recheck.saturating_duration_since(started_at));
    let hard_us = duration_us_u64(probe_timeout);
    let next =
        match advance_probe_recheck_deadline_us(now_us, cur_us, hard_us, MIGRATED_PROBE_RECHECK_US)
        {
            Some(next_us) => (started_at + Duration::from_micros(next_us)).min(hard_deadline),
            None => hard_deadline,
        };
    if next > now {
        Some(next)
    } else {
        Some(hard_deadline)
    }
}

impl MigratedPathProbe {
    fn tracked_path(&self) -> Option<PathTuple> {
        match self.state {
            State::None => None,
            State::Unverified { path }
            | State::Queued { path, .. }
            | State::InFlight { path, .. }
            | State::Verified { path, .. }
            | State::Failed { path } => Some(path),
        }
    }

    /// Synchronize state with the current active QUIC 4-tuple, returning `true`
    /// when a newly migrated path enters `Unverified` for the first time.
    pub(crate) fn sync_active_path(
        &mut self,
        initial_path: Option<PathTuple>,
        active_path: Option<PathTuple>,
    ) -> bool {
        if active_path.is_none() || active_path == initial_path {
            self.state = State::None;
            return false;
        }
        let Some(active) = active_path else {
            return false;
        };
        if self.tracked_path() != Some(active) {
            self.state = State::Unverified { path: active };
            return true;
        }
        false
    }

    pub(crate) fn validation_for(&self, active_path: Option<PathTuple>) -> MigratedValidationState {
        match self.state {
            State::Verified {
                path,
                verified_inner_mtu,
                verified_outer_mtu,
            } if Some(path) == active_path => MigratedValidationState::Verified {
                verified_inner_mtu,
                verified_outer_mtu,
            },
            State::Failed { path } if Some(path) == active_path => MigratedValidationState::Failed,
            _ => MigratedValidationState::Unverified,
        }
    }

    pub(crate) fn front_probe_outer_cap(
        &self,
        active_path: PathTuple,
        sent: usize,
    ) -> Option<usize> {
        match self.state {
            State::Queued {
                path,
                probe_outer_cap,
                target_dgram_sent,
                ..
            } if path == active_path => {
                crate::tunnel::ip_mtu::front_probe_cap(target_dgram_sent, sent, probe_outer_cap)
            }
            _ => None,
        }
    }

    pub(crate) fn is_queued(&self) -> bool {
        matches!(self.state, State::Queued { .. })
    }

    pub(crate) fn is_active_probe(&self) -> bool {
        matches!(self.state, State::Queued { .. } | State::InFlight { .. })
    }

    pub(crate) fn next_deadline(&self, probe_timeout: Duration) -> Option<Instant> {
        match self.state {
            State::Queued {
                started_at,
                next_recheck_at,
                ..
            }
            | State::InFlight {
                started_at,
                next_recheck_at,
                ..
            } => Some(next_recheck_at.min(started_at + probe_timeout)),
            State::None
            | State::Unverified { .. }
            | State::Verified { .. }
            | State::Failed { .. } => None,
        }
    }

    pub(crate) fn ensure_probe_started(
        &mut self,
        quic: &mut ServerQuic,
        initial_path: Option<PathTuple>,
        stream_id: u64,
        max_probes: u8,
        now: Instant,
    ) -> MigratedValidationState {
        let active_path = active_path_tuple(quic);
        if self.sync_active_path(initial_path, active_path) {
            purge_oversized_migrated_dgrams(quic, QUIC_MIN_UDP_PAYLOAD_SIZE);
        }
        if let State::Unverified { path } = self.state {
            self.queue_attempt(quic, path, stream_id, 0, now, max_probes, now);
        }
        self.validation_for(active_path)
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_attempt(
        &mut self,
        quic: &mut ServerQuic,
        path: PathTuple,
        stream_id: u64,
        attempts: u8,
        started_at: Instant,
        max_probes: u8,
        now: Instant,
    ) {
        if attempts >= max_probes {
            self.state = State::Failed { path };
            return;
        }
        let Some(probe) = build_migrated_ipv6_mtu_probe(stream_id, quic.dgram_max_writable_len())
        else {
            self.state = State::Failed { path };
            return;
        };
        let probe_outer_cap = probe
            .len()
            .saturating_add(MIN_QUIC_PACKET_OVERHEAD)
            .saturating_add(quic.destination_id().len())
            .saturating_add(QUIC_DGRAM_FRAME_OVERHEAD);
        let Some(active_stats) = quic
            .path_stats()
            .find(|p| p.active && (p.local_addr, p.peer_addr) == path)
        else {
            self.state = State::Unverified { path };
            return;
        };
        match quic.dgram_send(&probe) {
            Ok(()) => {
                let target_dgram_sent = active_stats
                    .dgram_sent
                    .saturating_add(quic.dgram_send_queue_len());
                self.state = State::Queued {
                    path,
                    stream_id,
                    attempts: attempts.saturating_add(1),
                    started_at,
                    next_recheck_at: now + Duration::from_micros(MIGRATED_PROBE_RECHECK_US),
                    target_dgram_sent,
                    probe_payload_len: probe.len(),
                    probe_outer_cap,
                    probe_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                };
            }
            Err(quiche::Error::Done) => {
                self.state = State::Unverified { path };
            }
            Err(_) => {
                self.state = State::Failed { path };
            }
        }
    }

    pub(crate) fn capture_send_snapshot(&self, quic: &ServerQuic) -> Option<ProbePreSendSnapshot> {
        if !self.is_queued() {
            return None;
        }
        let stats = quic.stats();
        Some(ProbePreSendSnapshot {
            conn_sent_bytes: stats.sent_bytes,
            conn_acked_bytes: stats.acked_bytes,
            conn_lost_bytes: stats.lost_bytes,
        })
    }

    pub(crate) fn observe_wire_send(
        &mut self,
        quic: &mut ServerQuic,
        pre_send: ProbePreSendSnapshot,
        write_len: usize,
        send_info: Option<quiche::SendInfo>,
        now: Instant,
    ) {
        let State::Queued {
            path,
            stream_id,
            attempts,
            started_at,
            target_dgram_sent,
            probe_payload_len,
            probe_inner_mtu,
            ..
        } = self.state
        else {
            return;
        };

        let active = active_path_tuple(quic);
        if active != Some(path) {
            if let Some(new_path) = active {
                self.state = State::Unverified { path: new_path };
            } else {
                self.state = State::None;
            }
            return;
        }

        let Some(p) = quic
            .path_stats()
            .find(|p| p.active && (p.local_addr, p.peer_addr) == path)
        else {
            return;
        };

        if p.dgram_sent < target_dgram_sent {
            return;
        }

        let wire_time = send_info.map_or(now, |info| info.at.max(now));
        let max_ack_delay_ms = quic
            .peer_transport_params()
            .map_or(DEFAULT_MAX_ACK_DELAY_MS, |tp| tp.max_ack_delay);
        let loss_window_ms = migrated_probe_loss_window_ms(
            duration_ms_u64(p.rtt),
            duration_ms_u64(p.max_rtt.unwrap_or(p.rtt)),
            duration_ms_u64(p.rttvar),
            max_ack_delay_ms,
        );
        let probe_wire_len = u64::try_from(write_len.max(probe_payload_len)).unwrap_or(u64::MAX);
        let post_conn = quic.stats();

        let loss_window = Duration::from_millis(loss_window_ms);
        self.state = State::InFlight {
            path,
            stream_id,
            attempts,
            started_at,
            sent_at: wire_time,
            next_recheck_at: wire_time + loss_window,
            loss_window,
            probe_wire_len,
            probe_inner_mtu,
            sent_bytes_before: pre_send.conn_sent_bytes,
            sent_bytes_with_probe: post_conn.sent_bytes,
            acked_bytes_before: pre_send.conn_acked_bytes,
            acked_bytes_at_send: post_conn.acked_bytes,
            lost_bytes_before: pre_send.conn_lost_bytes,
            spurious_lost_at_send: post_conn.spurious_lost,
            dgram_lost_at_send: p.dgram_lost,
            path_lost_bytes_at_send: p.lost_bytes,
            pto_count_at_send: p.total_pto_count,
        };
        // Emit an immediate tiny ack-eliciting packet on the same active path
        // so that if the >= 1280-byte probe is blackholed, the client's ACK of
        // this follow-up packet triggers rapid RFC 9002 loss detection.
        let _ = quic.send_ack_eliciting();
    }

    pub(crate) fn poll(
        &mut self,
        quic: &mut ServerQuic,
        initial_path: Option<PathTuple>,
        max_probes: u8,
        probe_timeout: Duration,
        retry_stream_id: Option<u64>,
        now: Instant,
    ) -> bool {
        let active_path = active_path_tuple(quic);
        if self.sync_active_path(initial_path, active_path) {
            purge_oversized_migrated_dgrams(quic, QUIC_MIN_UDP_PAYLOAD_SIZE);
        }

        match self.state {
            State::Queued {
                path,
                started_at,
                ref mut next_recheck_at,
                ..
            } => {
                if let Some(next) =
                    advance_recheck_instant(started_at, probe_timeout, *next_recheck_at, now)
                {
                    *next_recheck_at = next;
                    return false;
                }
                purge_oversized_migrated_dgrams(quic, QUIC_MIN_UDP_PAYLOAD_SIZE);
                self.state = State::Failed { path };
                true
            }
            State::InFlight {
                path,
                stream_id,
                attempts,
                started_at,
                sent_at,
                ref mut next_recheck_at,
                loss_window,
                probe_wire_len,
                probe_inner_mtu,
                sent_bytes_before,
                sent_bytes_with_probe,
                acked_bytes_before,
                acked_bytes_at_send,
                lost_bytes_before,
                spurious_lost_at_send,
                dgram_lost_at_send,
                path_lost_bytes_at_send,
                pto_count_at_send,
            } => {
                let Some(p) = quic
                    .path_stats()
                    .find(|p| p.active && (p.local_addr, p.peer_addr) == path)
                else {
                    self.state = State::Unverified { path };
                    return false;
                };
                let conn_stats = quic.stats();
                let in_flight_before_ub = sent_bytes_before
                    .saturating_sub(acked_bytes_before)
                    .saturating_sub(lost_bytes_before);
                let sent_after = conn_stats.sent_bytes.saturating_sub(sent_bytes_with_probe);
                let acked_since_before = conn_stats.acked_bytes.saturating_sub(acked_bytes_before);
                let acked_since_send = conn_stats.acked_bytes.saturating_sub(acked_bytes_at_send);
                let dgram_lost_increased = p.dgram_lost > dgram_lost_at_send;
                let path_lost_bytes_delta = p.lost_bytes.saturating_sub(path_lost_bytes_at_send);
                let spurious_lost_increased = conn_stats.spurious_lost > spurious_lost_at_send;
                let pto_fired = p.total_pto_count > pto_count_at_send;
                let loss_window_elapsed = now.saturating_duration_since(sent_at) >= loss_window;
                let quic_timeout_due = quic.timeout_instant().is_some_and(|t| t <= now);
                let probe_deadline_expired =
                    now.saturating_duration_since(started_at) >= probe_timeout;

                let outcome = evaluate_migrated_probe_step(MigratedProbeEvalInput {
                    attempts,
                    max_probes,
                    probe_wire_len,
                    in_flight_before_ub,
                    sent_after,
                    acked_since_before,
                    acked_since_send,
                    dgram_lost_increased,
                    path_lost_bytes_delta,
                    spurious_lost_increased,
                    pto_fired,
                    loss_window_elapsed,
                    quic_timeout_due,
                    probe_deadline_expired,
                });

                match outcome {
                    MigratedProbeOutcome::Pending => {
                        if let Some(next) = advance_recheck_instant(
                            started_at,
                            probe_timeout,
                            *next_recheck_at,
                            now,
                        ) {
                            *next_recheck_at = next;
                            false
                        } else {
                            self.state = State::Failed { path };
                            true
                        }
                    }
                    MigratedProbeOutcome::Verified => {
                        let verified_outer_mtu =
                            usize::try_from(probe_wire_len).unwrap_or(usize::MAX);
                        purge_oversized_migrated_dgrams(quic, verified_outer_mtu);
                        self.state = State::Verified {
                            path,
                            verified_inner_mtu: probe_inner_mtu,
                            verified_outer_mtu,
                        };
                        true
                    }
                    MigratedProbeOutcome::Failed => {
                        self.state = State::Failed { path };
                        true
                    }
                    MigratedProbeOutcome::ProbeLost => {
                        if let Some(sid) = retry_stream_id {
                            self.queue_attempt(
                                quic, path, sid, attempts, started_at, max_probes, now,
                            );
                            true
                        } else {
                            let _ = stream_id;
                            self.state = State::Unverified { path };
                            false
                        }
                    }
                }
            }
            State::None
            | State::Unverified { .. }
            | State::Verified { .. }
            | State::Failed { .. } => false,
        }
    }
}

/// Purge outgoing queued DATAGRAMs that cannot fit inside an outer UDP packet of
/// `outer_udp_cap` bytes so pre-migration or expired-probe frames cannot wedge
/// `quiche`'s send queue.
pub(crate) fn purge_oversized_migrated_dgrams(quic: &mut ServerQuic, outer_udp_cap: usize) {
    let max_dgram = max_dgram_payload_for_outer_udp_cap(outer_udp_cap, quic.destination_id().len());
    quic.dgram_purge_outgoing(|dgram| dgram.len() > max_dgram);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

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

    fn path(id: u16) -> PathTuple {
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 4433);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40_000 + id);
        (local, peer)
    }

    #[test]
    fn dst_migrated_path_probe_multi_migration_state_machine_64_seeds() {
        let initial = path(0);
        let paths = [
            None,
            Some(initial),
            Some(path(1)),
            Some(path(2)),
            Some(path(3)),
            Some(path(4)),
        ];
        let writables = [
            None,
            Some(0usize),
            Some(1200),
            Some(1280),
            Some(1285),
            Some(1350),
            Some(1500),
        ];
        let probe_timeout = Duration::from_secs(5);
        let origin = Instant::now();

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x9f2c_71d8_4e03_ab65);
            let mut probe = MigratedPathProbe::default();
            let mut prev_active: Option<PathTuple> = None;

            for step in 0usize..150 {
                // Randomize active path including returns to initial and switches across 4 migrated paths.
                let active = paths[rng.next_u64() as usize % paths.len()];
                let transitioned = probe.sync_active_path(Some(initial), active);
                match active {
                    None => {
                        assert!(!transitioned, "seed={seed} step={step}");
                        assert_eq!(
                            probe.validation_for(active),
                            MigratedValidationState::Unverified
                        );
                        assert_eq!(probe.next_deadline(probe_timeout), None);
                    }
                    Some(p) if p == initial => {
                        assert!(!transitioned, "seed={seed} step={step}");
                        assert_eq!(
                            probe.validation_for(active),
                            MigratedValidationState::Unverified
                        );
                        assert_eq!(probe.next_deadline(probe_timeout), None);
                    }
                    Some(p) => {
                        if prev_active == Some(p) {
                            assert!(!transitioned, "seed={seed} step={step}");
                        } else {
                            assert!(transitioned, "seed={seed} step={step}");
                            assert_eq!(
                                probe.validation_for(active),
                                MigratedValidationState::Unverified
                            );
                        }
                        // Repeated sync on the same migrated path never re-triggers transition.
                        assert!(!probe.sync_active_path(Some(initial), active));
                        // Inject terminal state on `p`, then verify queries for any OTHER path never see it.
                        match rng.next_u64() % 3 {
                            0 => {
                                probe.state = State::Verified {
                                    path: p,
                                    verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                                    verified_outer_mtu: 1328,
                                };
                                assert_eq!(
                                    probe.validation_for(Some(p)),
                                    MigratedValidationState::Verified {
                                        verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                                        verified_outer_mtu: 1328,
                                    }
                                );
                                assert_eq!(
                                    probe.validation_for(Some(path(99))),
                                    MigratedValidationState::Unverified
                                );
                            }
                            1 => {
                                probe.state = State::Failed { path: p };
                                assert_eq!(
                                    probe.validation_for(Some(p)),
                                    MigratedValidationState::Failed
                                );
                                assert_eq!(
                                    probe.validation_for(Some(path(99))),
                                    MigratedValidationState::Unverified
                                );
                            }
                            _ => {}
                        }
                    }
                }
                prev_active = active;

                // Exercise probe builder invariants across valid/invalid stream IDs and writables.
                let qsid_base = rng.next_u64() % 200_000;
                let stream_id = if (rng.next_u64() % 8) == 1 {
                    qsid_base * 4 + 1
                } else {
                    qsid_base * 4
                };
                let max_writable = writables[rng.next_u64() as usize % writables.len()];
                let built = build_migrated_ipv6_mtu_probe(stream_id, max_writable);
                if (stream_id & 3) != 0 {
                    assert!(built.is_none(), "seed={seed} step={step}");
                } else {
                    let payload = built.expect("valid bidirectional stream id builds probe");
                    let (qsid, qlen) = masque_wire::varint::decode(&payload).unwrap();
                    let (ctx, clen) = masque_wire::varint::decode(&payload[qlen..]).unwrap();
                    assert_eq!(qsid, stream_id / 4, "seed={seed} step={step}");
                    assert_eq!(ctx, MIGRATED_PROBE_CONTEXT_ID, "seed={seed} step={step}");
                    let header_len = qlen + clen;
                    let inner_len = payload.len() - header_len;
                    assert!(
                        (IPV6_MIN_TUNNEL_MTU..=IPV6_MIN_TUNNEL_MTU + MIGRATED_PROBE_PN_MARGIN)
                            .contains(&inner_len),
                        "seed={seed} step={step}"
                    );
                    if let Some(writable) = max_writable
                        && writable >= header_len + IPV6_MIN_TUNNEL_MTU
                    {
                        assert!(payload.len() <= writable, "seed={seed} step={step}");
                    }
                }

                // Exercise advance_recheck_instant strict monotonicity and bounded expiry.
                let mut now = origin;
                let mut recheck = origin + Duration::from_micros(MIGRATED_PROBE_RECHECK_US);
                let hard_deadline = origin + probe_timeout;
                let mut iters = 0usize;
                loop {
                    let step_ms = 1 + (rng.next_u64() % 1_200);
                    now += Duration::from_millis(step_ms);
                    iters += 1;
                    match advance_recheck_instant(origin, probe_timeout, recheck, now) {
                        Some(next) => {
                            assert!(
                                now < next && next <= hard_deadline,
                                "seed={seed} step={step}"
                            );
                            recheck = next;
                        }
                        None => {
                            assert!(now >= hard_deadline, "seed={seed} step={step}");
                            break;
                        }
                    }
                    assert!(iters < 6_000, "seed={seed} step={step}: did not terminate");
                }
            }
        }
    }
}
