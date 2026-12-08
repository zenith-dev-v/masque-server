//! HTTP/3 shard output operations.

use super::*;
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use crate::tunnel::udp::UdpTunnel;

const MAX_READY_BATCH_CONNECTIONS: usize = 8;

/// Cap per-quantum UDP GSO coalescing on `io_uring` native-datagram
/// connections so combined QUIC+target rounds do not emit 32-segment
/// unpaced super-packets that burst-lock interactive datagram peers.
/// Bulk TCP/stream connections coalesce up to the per-batch datagram ceiling.
#[cfg(target_os = "linux")]
const MAX_URING_UDP_GSO_SEGMENTS: usize = 8;

#[cfg(target_os = "linux")]
const BATCH_BYTE_LIMIT: usize = crate::net::quic::UDP_MAX_GSO_PAYLOAD;
#[cfg(not(target_os = "linux"))]
const BATCH_BYTE_LIMIT: usize = MAX_DATAGRAM_SIZE;

fn effective_send_quantum(
    share_connection: bool,
    quiche_send_quantum: usize,
    max_packet_size: usize,
    cap_udp_gso_burst: bool,
) -> usize {
    let quantum = if share_connection {
        quiche_send_quantum
            .max(max_packet_size)
            .min(MAX_DATAGRAM_SIZE)
    } else {
        MAX_DATAGRAM_SIZE
    };
    #[cfg(target_os = "linux")]
    if cap_udp_gso_burst {
        return quantum.min(max_packet_size.saturating_mul(MAX_URING_UDP_GSO_SEGMENTS));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cap_udp_gso_burst;
    quantum
}

impl Shard {
    /// Reject unverified Basic credentials with the same empty 404 as an
    /// unsupported request, including when verification is overloaded.
    pub(super) fn send_auth_rejection(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
    ) {
        Self::send_error_response(h3, quic, pending_errors, stream_id, 404);
    }

    /// Send an HTTP error response.
    pub(super) fn send_error_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
        status: u16,
    ) {
        pending_errors.send(h3, quic, stream_id, status);
    }

    /// Drive the connections with work pending: handle timers, flush outgoing
    /// packets, and queue each one's next wakeup.
    pub(super) async fn drive_connections(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        batch: &mut SendPacketBatch,
        pacing_timer: crate::connection::PacingTimer,
    ) {
        self.drive_connections_with_clock(dirty, out, batch, pacing_timer, Instant::now)
            .await;
    }

    async fn drive_connections_with_clock<F: FnMut() -> Instant>(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        batch: &mut SendPacketBatch,
        pacing_timer: crate::connection::PacingTimer,
        mut clock: F,
    ) {
        let socket = self.socket.as_mut().expect("Tokio shard socket present");
        let connections = &mut self.connections;
        let timers = &mut self.timers;
        let metrics = &self.metrics;
        let max_datagram_size = self.max_datagram_size;
        let share_ready = cfg!(target_os = "linux") && dirty.len() > 1;
        batch.clear();

        for (position, index) in dirty.iter().enumerate() {
            // Bound how many other connections can run before an already
            // ready packet leaves, including connections with no output.
            if share_ready
                && position.is_multiple_of(MAX_READY_BATCH_CONNECTIONS)
                && !batch.is_empty()
            {
                Self::flush_ready_batch(socket, batch, metrics).await;
            }
            let Some(client) = connections.get_mut(index) else {
                continue;
            };
            let share_connection = share_ready
                && !client.streams.rows::<UdpTunnel>().is_empty()
                && client.native_datagrams()
                && client.streams.rows::<TcpTunnel>().is_empty()
                && client.streams.rows::<PendingTcpTunnel>().is_empty()
                && client.deferred_send.deadline().is_none();
            if !share_connection && !batch.is_empty() {
                Self::flush_ready_batch(socket, batch, metrics).await;
            }

            client.expire_first_auth();
            client.quic.on_timeout();
            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                client.deferred_send.discard();
                client.pending_error_responses.clear();
            } else if let Some(h3) = client.h3.as_mut() {
                client.pending_error_responses.retry(h3, &mut client.quic);
            }
            client.flush_capsule_output();
            let pacing_horizon = client.pacing_horizon(pacing_timer);
            if client.is_authenticated_active() {
                self.shared
                    .record_pacing_horizon(pacing_timer, pacing_horizon);
            }
            let allow_deferred_prefetch = client.allows_deferred_prefetch();

            // Drain up to a bounded batch of pacing-ready packets per iteration
            // without truncating single-connection streams at minimum quantum.
            loop {
                let queued_before = batch.packet_count();
                batch.start_group();
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let write_cap = max_packet_size
                    .max(max_datagram_size)
                    .min(MAX_DATAGRAM_SIZE);
                let send_quantum = effective_send_quantum(
                    share_connection,
                    client.quic.send_quantum(),
                    max_packet_size,
                    false,
                );
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                // `quiche::Connection::send()` serializes and accounts a
                // packet before returning its desired release time. Resume a
                // group retained by the previous loop once its first packet
                // is due. Release up to one pacing horizon ahead to batch sends.
                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(&mut clock);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + pacing_horizon;
                    while batch.packet_count() < MAX_BATCH_PACKETS
                        && let Some((packet, send_info)) =
                            client.deferred_send.take_if_due(release_horizon)
                    {
                        generated_bytes += packet.len();
                        batch.push(&packet, send_info, socket.udp_gso_enabled(), send_quantum);
                        client.deferred_send.recycle(packet);
                    }
                    pacing_blocked = client.deferred_send.deadline().is_some();
                }

                while !pacing_blocked
                    && batch.packet_count() + client.deferred_send.len() < MAX_BATCH_PACKETS
                    // Keep combined batch payloads bounded, even when a single
                    // connection coalesces beyond its minimum BBRv2 quantum.
                    && (batch.packet_count() == queued_before
                        || batch.byte_count().saturating_add(max_packet_size) <= BATCH_BYTE_LIMIT)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(max_packet_size)
                {
                    let quic = &mut client.quic;
                    let deferred = &mut client.deferred_send;
                    let mut handle_packet = |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                        // Serialize a bounded group ahead of its release time.
                        // Pure TCP connections may prefetch across one horizon;
                        // datagram/mixed connections hold at most one boundary packet.
                        let immediate = deferred.len() == 0 && {
                            let cached = *quantum_now.get_or_insert_with(&mut clock);
                            crate::connection::within_pacing_horizon(
                                cached,
                                send_info.at,
                                pacing_horizon,
                            ) || {
                                let fresh = clock();
                                quantum_now = Some(fresh);
                                crate::connection::within_pacing_horizon(
                                    fresh,
                                    send_info.at,
                                    pacing_horizon,
                                )
                            }
                        };
                        if immediate {
                            true
                        } else {
                            deferred.schedule(packet, send_info);
                            if !allow_deferred_prefetch || !deferred.can_prefetch(pacing_horizon) {
                                pacing_blocked = true;
                            }
                            false
                        }
                    };

                    let write = match batch.try_write_in_place(
                        write_cap,
                        socket.udp_gso_enabled(),
                        send_quantum,
                        |buf| quic.send(buf),
                        |packet, send_info| handle_packet(packet, send_info),
                    ) {
                        Ok((write, _accepted)) => write,
                        Err(quiche::Error::BufferTooShort) if write_cap < MAX_DATAGRAM_SIZE => {
                            let (write, send_info) = match quic.send(out) {
                                Ok(v) => v,
                                Err(quiche::Error::Done) => {
                                    quiche_done = true;
                                    break;
                                }
                                Err(e) => {
                                    error!(%e, "quiche send error");
                                    quic.close(false, 0x1, b"send error").ok();
                                    deferred.discard();
                                    quiche_done = true;
                                    break;
                                }
                            };
                            if handle_packet(&out[..write], send_info) {
                                batch.push(
                                    &out[..write],
                                    send_info,
                                    socket.udp_gso_enabled(),
                                    send_quantum,
                                );
                            }
                            write
                        }
                        Err(quiche::Error::Done) => {
                            quiche_done = true;
                            break;
                        }
                        Err(e) => {
                            error!(%e, "quiche send error");
                            quic.close(false, 0x1, b"send error").ok();
                            client.deferred_send.discard();
                            quiche_done = true;
                            break;
                        }
                    };

                    generated_bytes += write;
                }

                if batch.packet_count() == queued_before {
                    break;
                }

                let deferred = client.deferred_send.deadline().is_some();
                if share_connection
                    && quiche_done
                    && !deferred
                    && batch.packet_count() < MAX_BATCH_PACKETS
                    && batch.byte_count().saturating_add(max_packet_size) <= BATCH_BYTE_LIMIT
                {
                    // Only share a completed quantum of already ready packets.
                    // Flush in this round, without waiting for another event.
                    break;
                }
                Self::flush_ready_batch(socket, batch, metrics).await;
                if quiche_done || pacing_blocked || deferred {
                    break;
                }
            }

            // quiche's timer moves on nearly every recv and send, so the
            // connection's next wakeup is only knowable once it is fully
            // driven.
            Self::reschedule(client, timers);
            client.sync_metrics();
        }
        if !batch.is_empty() {
            Self::flush_ready_batch(socket, batch, metrics).await;
        }
    }

    async fn flush_ready_batch(
        socket: &mut QuicUdpSocket,
        batch: &mut SendPacketBatch,
        metrics: &ShardMetrics,
    ) {
        let udp_gso_before_send = socket.udp_gso_enabled();
        match socket.send_batch(batch).await {
            Ok(()) => metrics.record_send_batch(batch.packet_count(), batch.byte_count()),
            Err(error) => warn!(%error, "socket send error"),
        }
        if udp_gso_before_send && !socket.udp_gso_enabled() {
            metrics.disable_udp_gso();
        }
        batch.clear();
    }

    /// Drive dirty connections directly into `ShardUring`'s pinned send slots.
    /// Returns `true` when queued QUIC send SQEs remain unsubmitted.
    #[cfg(target_os = "linux")]
    pub(super) fn drive_connections_uring(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        uring: &mut crate::net::quic_uring::ShardUring,
        std_socket: &std::net::UdpSocket,
    ) -> bool {
        let connections = &mut self.connections;
        let timers = &mut self.timers;
        let metrics = &self.metrics;
        let max_datagram_size = self.max_datagram_size;
        let share_ready = dirty.len() > 1;
        let mut batch_packets = 0usize;
        let mut batch_bytes = 0usize;
        let mut has_unsubmitted_quic_sends = false;

        for (position, index) in dirty.iter().enumerate() {
            if share_ready
                && position.is_multiple_of(MAX_READY_BATCH_CONNECTIONS)
                && batch_packets > 0
            {
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                if uring.pending_sqes() > 0 {
                    let _ = uring.submit();
                    self.shared.record_uring_quic_send_submit();
                    has_unsubmitted_quic_sends = false;
                }
                batch_packets = 0;
                batch_bytes = 0;
            }
            let Some(client) = connections.get_mut(index) else {
                continue;
            };
            let udp_datagram_only = !client.streams.rows::<UdpTunnel>().is_empty()
                && client.native_datagrams()
                && client.streams.rows::<TcpTunnel>().is_empty()
                && client.streams.rows::<PendingTcpTunnel>().is_empty();
            let share_connection =
                share_ready && udp_datagram_only && client.deferred_send.deadline().is_none();
            if !share_connection && batch_packets > 0 {
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                batch_packets = 0;
                batch_bytes = 0;
            }

            client.expire_first_auth();
            client.quic.on_timeout();
            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                client.deferred_send.discard();
                client.pending_error_responses.clear();
            } else if let Some(h3) = client.h3.as_mut() {
                client.pending_error_responses.retry(h3, &mut client.quic);
            }
            client.flush_capsule_output();
            let pacing_horizon = client.pacing_horizon(crate::connection::PacingTimer::Precise);
            let allow_deferred_prefetch = client.allows_deferred_prefetch();

            loop {
                let queued_before = batch_packets;
                uring.start_quic_group(std_socket, metrics);
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let write_cap = max_packet_size
                    .max(max_datagram_size)
                    .min(MAX_DATAGRAM_SIZE);
                let cap_udp_gso_burst = uring.udp_gso_enabled() && udp_datagram_only;
                let max_quantum_packets = if cap_udp_gso_burst {
                    MAX_URING_UDP_GSO_SEGMENTS
                } else {
                    MAX_BATCH_PACKETS
                };
                let send_quantum = effective_send_quantum(
                    share_connection,
                    client.quic.send_quantum(),
                    max_packet_size,
                    cap_udp_gso_burst,
                );
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(Instant::now);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + pacing_horizon;
                    while batch_packets - queued_before < max_quantum_packets
                        && batch_packets < MAX_BATCH_PACKETS
                        && let Some((packet, send_info)) =
                            client.deferred_send.take_if_due(release_horizon)
                    {
                        generated_bytes += packet.len();
                        batch_packets += 1;
                        batch_bytes += packet.len();
                        uring.push_quic_packet(
                            &packet,
                            send_info,
                            send_quantum,
                            true,
                            std_socket,
                            metrics,
                        );
                        client.deferred_send.recycle(packet);
                    }
                    pacing_blocked = client.deferred_send.deadline().is_some();
                }

                while !pacing_blocked
                    && batch_packets - queued_before < max_quantum_packets
                    && batch_packets + client.deferred_send.len() < MAX_BATCH_PACKETS
                    && (batch_packets == queued_before
                        || batch_bytes.saturating_add(max_packet_size) <= BATCH_BYTE_LIMIT)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(max_packet_size)
                {
                    let quic = &mut client.quic;
                    let deferred = &mut client.deferred_send;
                    let mut handle_packet = |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                        let immediate = deferred.len() == 0 && {
                            let cached = *quantum_now.get_or_insert_with(Instant::now);
                            crate::connection::within_pacing_horizon(
                                cached,
                                send_info.at,
                                pacing_horizon,
                            ) || {
                                let fresh = Instant::now();
                                quantum_now = Some(fresh);
                                crate::connection::within_pacing_horizon(
                                    fresh,
                                    send_info.at,
                                    pacing_horizon,
                                )
                            }
                        };
                        if immediate {
                            true
                        } else {
                            deferred.schedule(packet, send_info);
                            if !allow_deferred_prefetch || !deferred.can_prefetch(pacing_horizon) {
                                pacing_blocked = true;
                            }
                            false
                        }
                    };

                    let write = match uring.try_write_quic_in_place(
                        write_cap,
                        send_quantum,
                        true,
                        std_socket,
                        metrics,
                        |buf| quic.send(buf),
                        |packet, send_info| handle_packet(packet, send_info),
                    ) {
                        Ok((write, accepted)) => {
                            if accepted {
                                batch_packets += 1;
                                batch_bytes += write;
                            }
                            write
                        }
                        Err(quiche::Error::BufferTooShort) if write_cap < MAX_DATAGRAM_SIZE => {
                            let (write, send_info) = match quic.send(out) {
                                Ok(v) => v,
                                Err(quiche::Error::Done) => {
                                    quiche_done = true;
                                    break;
                                }
                                Err(e) => {
                                    error!(%e, "quiche send error");
                                    quic.close(false, 0x1, b"send error").ok();
                                    deferred.discard();
                                    quiche_done = true;
                                    break;
                                }
                            };
                            if handle_packet(&out[..write], send_info) {
                                uring.push_quic_packet(
                                    &out[..write],
                                    send_info,
                                    send_quantum,
                                    true,
                                    std_socket,
                                    metrics,
                                );
                                batch_packets += 1;
                                batch_bytes += write;
                            }
                            write
                        }
                        Err(quiche::Error::Done) => {
                            quiche_done = true;
                            break;
                        }
                        Err(e) => {
                            error!(%e, "quiche send error");
                            quic.close(false, 0x1, b"send error").ok();
                            client.deferred_send.discard();
                            quiche_done = true;
                            break;
                        }
                    };

                    generated_bytes += write;
                }

                if batch_packets == queued_before {
                    break;
                }

                let deferred = client.deferred_send.deadline().is_some();
                if share_connection
                    && quiche_done
                    && !deferred
                    && batch_packets < MAX_BATCH_PACKETS
                    && batch_bytes.saturating_add(max_packet_size) <= BATCH_BYTE_LIMIT
                {
                    break;
                }
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                batch_packets = 0;
                batch_bytes = 0;
                if quiche_done || pacing_blocked || deferred {
                    break;
                }
                let _ = uring.submit();
                self.shared.record_uring_quic_send_submit();
                has_unsubmitted_quic_sends = false;
            }

            Self::reschedule(client, timers);
            client.sync_metrics();
        }
        if batch_packets > 0 {
            uring.finish_quic_group(std_socket, metrics);
            has_unsubmitted_quic_sends = true;
        }
        has_unsubmitted_quic_sends
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::SourceAdmissionLimiter;
    use crate::connection::{
        CONN_ID_LEN, ClientConnection, PACING_HORIZON, PacingTimer, ServerBufFactory,
    };
    use crate::datagram::DatagramHeader;
    use crate::metrics::Metrics;
    use crate::tunnel::ip::IpTunnel;
    use crate::tunnel::resolver::ResolverBudget;
    use crate::tunnel::tcp::PendingTcpTunnel;
    use crate::tunnel::udp::{EarlyUdpBudget, PendingUdpTunnel};
    use quiche::test_utils::{Pipe, emit_flight, process_flight};

    fn established_client_with_rtt(
        one_way_delay: Option<Duration>,
        cc_algorithm: Option<&str>,
    ) -> (Pipe<ServerBufFactory>, ClientConnection) {
        let dir = crate::test_support::TempDir::new("shard-output-pacing");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        config
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.set_max_idle_timeout(30_000);
        config.verify_peer(false);
        config.enable_dgram(true, 8, 8);
        if let Some(cc) = cc_algorithm {
            config.set_cc_algorithm_name(cc).unwrap();
        }

        let mut pipe = Pipe::<ServerBufFactory>::with_config_and_buf(&mut config).unwrap();
        if let Some(delay) = one_way_delay {
            while !pipe.client.is_established() || !pipe.server.is_established() {
                let c2s = emit_flight(&mut pipe.client).unwrap();
                std::thread::sleep(delay);
                process_flight(&mut pipe.server, c2s).unwrap();

                let s2c = emit_flight(&mut pipe.server).unwrap();
                std::thread::sleep(delay);
                process_flight(&mut pipe.client, s2c).unwrap();
            }
            pipe.advance().unwrap();
        } else {
            pipe.handshake().unwrap();
        }

        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let mut dummy_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let dummy_id = [0xbb; CONN_ID_LEN];
        let dummy_quic = quiche::connect_with_buffer_factory(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&dummy_id),
            local,
            peer,
            &mut dummy_cfg,
        )
        .unwrap();
        let quic = std::mem::replace(&mut pipe.server, dummy_quic);
        let metrics = Metrics::new(false)
            .register_listener(local, "http3", "none", 1, false, false)
            .remove(0);
        let client = ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            [0xaa; CONN_ID_LEN],
            ResolverBudget::default().connection(),
        );
        (pipe, client)
    }

    fn established_client() -> (Pipe<ServerBufFactory>, ClientConnection) {
        established_client_with_rtt(None, None)
    }

    #[test]
    fn pacing_predicates_cover_tcp_udp_ip_mixed_unauthenticated_and_closing() {
        let (_pipe, mut client) = established_client();
        let info = quiche::SendInfo {
            from: "127.0.0.1:443".parse().unwrap(),
            to: "127.0.0.1:50001".parse().unwrap(),
            at: Instant::now() + Duration::from_millis(2),
        };
        client.deferred_send.schedule(b"pkt", info);

        // No tunnels yet: not authenticated-active for extended pacing.
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);

        // Pure TCP tunnel: precise wakeup enabled, multi-packet prefetch allowed,
        // and coarse timer uses quiche's RTT-scaled release horizon.
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        assert!(client.is_authenticated_active());
        assert!(client.uses_precise_pacing());
        assert!(!client.has_datagram_tunnels());
        assert!(client.allows_deferred_prefetch());
        assert_eq!(client.pacing_horizon(PacingTimer::Precise), PACING_HORIZON);
        assert_eq!(
            client.pacing_horizon(PacingTimer::Coarse),
            client.quic.max_release_into_future()
        );

        // Unauthenticated connection never enables precise wakeup or widened horizon.
        client.first_auth_deadline = Some(Instant::now() + Duration::from_secs(10));
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);
        client.first_auth_deadline = None;

        // Mixed TCP + UDP: precise timer stays enabled, but multi-packet prefetch
        // is disabled so datagrams do not queue behind prefetched TCP bursts.
        client.streams.insert(
            4,
            PendingUdpTunnel::new(DatagramHeader::new(4).unwrap(), EarlyUdpBudget::default()),
        );
        assert!(client.uses_precise_pacing());
        assert!(client.has_datagram_tunnels());
        assert!(!client.allows_deferred_prefetch());

        // CONNECT-IP only: also gets precise wakeup and single-packet pacing boundary.
        client.streams.remove::<PendingTcpTunnel>(&0);
        client.streams.remove::<PendingUdpTunnel>(&4);
        client.streams.insert(8, IpTunnel::new(8));
        assert!(client.uses_precise_pacing());
        assert!(client.has_datagram_tunnels());
        assert!(!client.allows_deferred_prefetch());

        // Closing/draining connections drop precise pacing and discard deferred packets.
        client.quic.close(false, 0x0, b"closing").unwrap();
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);
    }

    #[test]
    fn effective_send_quantum_avoids_two_packet_floor_for_unshared_flows() {
        let two_packet_floor = 2 * 1350;
        assert_eq!(
            effective_send_quantum(false, two_packet_floor, 1350, false),
            MAX_DATAGRAM_SIZE
        );
        assert_eq!(
            effective_send_quantum(true, two_packet_floor, 1350, false),
            two_packet_floor
        );
        assert_eq!(effective_send_quantum(true, 900, 1350, false), 1350);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                effective_send_quantum(false, two_packet_floor, 1350, true),
                MAX_URING_UDP_GSO_SEGMENTS * 1350
            );
            assert_eq!(
                effective_send_quantum(true, 32 * 1350, 1350, true),
                MAX_URING_UDP_GSO_SEGMENTS * 1350
            );
        }
    }

    async fn bind_test_server(label: &str) -> crate::server::Server {
        let dir = crate::test_support::TempDir::new(label);
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = crate::config::ServerConfig::default();
        config.tls.cert_path = cert;
        config.tls.key_path = key;
        config.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        config.listeners[0].shards = 1;
        config.listeners[0].auth.enabled = false;
        config.ip_proxy.enabled = false;
        config.quic.enable_io_uring = false;
        config.quic.enable_udp_gso = false;
        config.quic.cc_algorithm = "bbr2".into();
        crate::server::Server::bind(config).await.unwrap()
    }

    #[tokio::test]
    async fn drive_connections_uses_widened_coarse_horizon_at_high_rtt() {
        let mut server = bind_test_server("shard-output-coarse-horizon").await;
        let shard_addr = server.listen_addrs()[0];
        let shard = &mut server.shards[0];

        let peer_rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_rx
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peer_addr = peer_rx.local_addr().unwrap();

        let (_pipe, mut client) =
            established_client_with_rtt(Some(Duration::from_millis(60)), Some("bbr2"));
        assert_eq!(
            client.quic.max_release_into_future(),
            Duration::from_millis(5),
            "expected ~120ms handshake RTT to clamp quiche pacing horizon to 5ms"
        );
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        client.streams.insert(
            4,
            PendingUdpTunnel::new(DatagramHeader::new(4).unwrap(), EarlyUdpBudget::default()),
        );
        shard.connections.insert(1, client);

        let fixed_now = Instant::now();
        let schedule_boundary_packets = |client: &mut ClientConnection| {
            client.deferred_send.discard();
            for (payload, offset) in [
                (&b"due-now"[..], Duration::ZERO),
                (&b"at-1ms"[..], Duration::from_millis(1)),
                (&b"past-1ms"[..], Duration::from_micros(1_001)),
                (&b"at-5ms"[..], Duration::from_millis(5)),
                (&b"past-5ms"[..], Duration::from_micros(5_001)),
            ] {
                client.deferred_send.schedule(
                    payload,
                    quiche::SendInfo {
                        from: shard_addr,
                        to: peer_addr,
                        at: fixed_now + offset,
                    },
                );
            }
        };
        let recv_udp = |rx: &std::net::UdpSocket, expected: usize| -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut buf = [0u8; 256];
            rx.set_nonblocking(false).unwrap();
            rx.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            for _ in 0..expected {
                if let Ok((len, _)) = rx.recv_from(&mut buf) {
                    out.push(buf[..len].to_vec());
                } else {
                    break;
                }
            }
            rx.set_nonblocking(true).unwrap();
            while let Ok((len, _)) = rx.recv_from(&mut buf) {
                out.push(buf[..len].to_vec());
            }
            out
        };

        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut batch = SendPacketBatch::new();

        // Precise timer keeps a strict 1 ms pacing horizon even if thread
        // preemption delays driving past 1 ms.
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        std::thread::sleep(Duration::from_millis(5));
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Precise, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 2),
            vec![b"due-now".to_vec(), b"at-1ms".to_vec()]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 3);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(1_001))
        );
        assert_eq!(
            shard
                .shared
                .max_precise_pacing_horizon_us
                .load(Ordering::Acquire),
            1_000
        );

        // Coarse timer on mixed TCP+UDP widens horizon to 5 ms and stops at 5 ms.
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 4),
            vec![
                b"due-now".to_vec(),
                b"at-1ms".to_vec(),
                b"past-1ms".to_vec(),
                b"at-5ms".to_vec(),
            ]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 1);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(5_001))
        );
        assert_eq!(
            shard
                .shared
                .max_coarse_pacing_horizon_us
                .load(Ordering::Acquire),
            5_000
        );

        // Coarse timer on pure TCP also uses the widened 5 ms horizon.
        shard
            .connections
            .get_mut(&1)
            .unwrap()
            .streams
            .remove::<PendingUdpTunnel>(&4);
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 4),
            vec![
                b"due-now".to_vec(),
                b"at-1ms".to_vec(),
                b"past-1ms".to_vec(),
                b"at-5ms".to_vec(),
            ]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 1);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(5_001))
        );

        // Unauthenticated connections never widen past the 1 ms pacing horizon.
        shard.connections.get_mut(&1).unwrap().first_auth_deadline =
            Some(Instant::now() + Duration::from_secs(10));
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 2),
            vec![b"due-now".to_vec(), b"at-1ms".to_vec()]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 3);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(1_001))
        );
    }

    #[tokio::test]
    async fn select_tokio_wakeup_counts_pacing_only_when_deferred_deadline_wins() {
        let mut server = bind_test_server("shard-tokio-wakeup-classification").await;
        let shard = &mut server.shards[0];

        let (_pipe, mut client) = established_client();
        client.index = 1;
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        let quic_timeout = client
            .quic
            .timeout_instant()
            .expect("established QUIC connection has idle timeout");
        let far_idle = quic_timeout + Duration::from_secs(60);
        let addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        // 1. Deferred packet earlier than QUIC/auth deadlines -> pacing + precise wakeup.
        let deferred_early = quic_timeout - Duration::from_secs(5);
        client.deferred_send.schedule(
            b"early",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_early,
            },
        );
        shard.connections.insert(1, client);
        Shard::reschedule(shard.connections.get_mut(&1).unwrap(), &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, deferred_early);
        assert!(wakeup.is_pacing);
        assert!(wakeup.precise);

        // 2. QUIC timeout earlier than pending deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        client.deferred_send.discard();
        let deferred_late = quic_timeout + Duration::from_secs(5);
        client.deferred_send.schedule(
            b"late",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_late,
            },
        );
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, quic_timeout);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 3. First-auth deadline earlier than deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        let auth_early = quic_timeout - Duration::from_secs(10);
        client.first_auth_deadline = Some(auth_early);
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, auth_early);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 4. Unauthenticated deferred packet earlier than auth/QUIC -> pacing, NOT precise.
        let client = shard.connections.get_mut(&1).unwrap();
        client.first_auth_deadline = Some(quic_timeout + Duration::from_secs(10));
        client.deferred_send.discard();
        client.deferred_send.schedule(
            b"unauth-early",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_early,
            },
        );
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, deferred_early);
        assert!(wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 5. Idle sweep or drain deadline earlier than deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        client.first_auth_deadline = None;
        Shard::reschedule(client, &mut shard.timers);
        let earlier_idle = deferred_early - Duration::from_secs(1);
        let wakeup = shard.select_tokio_wakeup(earlier_idle, None);
        assert_eq!(wakeup.deadline, earlier_idle);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        let earlier_drain = deferred_early - Duration::from_secs(2);
        let wakeup = shard.select_tokio_wakeup(far_idle, Some(earlier_drain));
        assert_eq!(wakeup.deadline, earlier_drain);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);
    }
}
