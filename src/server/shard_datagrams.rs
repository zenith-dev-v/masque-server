//! HTTP/3 shard datagrams operations.

use crate::tunnel::ip::IpTunnel;
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use bytes::Bytes;

use super::*;
use crate::connection::EarlyUdpDatagramResult;
use crate::datagram;
use crate::routing::RouteTarget;
use crate::server::tun_dispatch::{
    flush_pending_tun_batches, relay_http2_tun_packet, stage_forwarded_tun_packet,
};
use crate::tunnel::udp::UdpTunnel;
use crate::tunnel::udp_bind::state::{EgressDecision, IngressDecision};
use crate::wire_udp_bind::{
    decode_uncompressed_payload, encode_bound_datagram_payload, encoded_bound_datagram_payload_len,
};

#[inline]
pub(crate) fn advance_datagram_payload(mut wire: Bytes, payload_offset: usize) -> Bytes {
    bytes::Buf::advance(&mut wire, payload_offset);
    wire
}

pub(super) fn record_tun_write_outcome(
    result: std::io::Result<crate::tun::TunWriteOutcome>,
    metrics: &ShardMetrics,
) {
    match result {
        Ok(crate::tun::TunWriteOutcome::Written(_)) => {}
        Ok(crate::tun::TunWriteOutcome::Backpressured(_)) => {
            metrics.record_tun_write_backpressure_batch();
            debug!("TUN batch write encountered WouldBlock backpressure");
        }
        Err(error) => debug!(%error, "TUN batch write failed"),
    }
}

pub(super) fn flush_tun_send_nonblocking(
    tun: &TunManager,
    tun_send: &mut TunSendBatch,
    metrics: &ShardMetrics,
) {
    record_tun_write_outcome(tun.try_send_batch(tun_send), metrics);
}

#[derive(Debug, PartialEq, Eq)]
enum EgressIpOutcome {
    None,
    SendPtb(Vec<u8>, datagram::DatagramHeader),
    AbortIpv6Mtu,
}

#[derive(Debug, PartialEq, Eq)]
enum TunRelayOutcome {
    None,
    SendPtb(Vec<u8>),
    AbortIpv6Mtu,
}

#[allow(clippy::too_many_arguments)]
fn stage_validated_ip_to_tun(
    shared: &Shared,
    metrics: &ShardMetrics,
    tunnel: &mut IpTunnel,
    payload: &[u8],
    stream_id: u64,
    now: Instant,
    tun_mtu: usize,
    mtu_snapshot: super::shard_tunnels::QuicIpv6MtuSnapshot,
    mtu_policy: super::shard_tunnels::Ipv6MtuPolicy,
    tun_send: &mut TunSendBatch,
) -> EgressIpOutcome {
    let probe_deadline_expired = tunnel
        .ipv6_mtu_probe_started
        .is_some_and(|started| now.saturating_duration_since(started) >= mtu_policy.probe_timeout);
    let (native_effective_mtu, mtu_status) = mtu_snapshot.classify(
        tunnel.assigned_addrs.iter().any(std::net::IpAddr::is_ipv6),
        tunnel.header.len(),
        mtu_policy,
        probe_deadline_expired,
    );
    match mtu_status {
        crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient => {
            tunnel.ipv6_mtu_probe_started = None;
        }
        crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing => {
            tunnel.ipv6_mtu_probe_started.get_or_insert(now);
        }
        crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient => {
            return EgressIpOutcome::AbortIpv6Mtu;
        }
    }
    let effective_mtu = if mtu_snapshot.native_datagrams {
        native_effective_mtu
    } else {
        Some(tun_mtu)
    };
    if !super::tun_dispatch::validate_client_ip_packet(
        payload,
        &tunnel.assigned_addrs,
        &tunnel.ip_policy,
        &tunnel.scope,
        stream_id,
        "http3",
    ) {
        return EgressIpOutcome::None;
    }
    if payload.len() > tun_mtu {
        metrics.record_ip_tun_oversize(1);
        let max_reply_len = effective_mtu.unwrap_or(0);
        if let Ok(ptb) =
            crate::icmp::build_packet_too_big(payload, tun_mtu, max_reply_len, shared.tun_gateways)
            && tunnel.egress_ptb_limiter.try_take(now)
        {
            tunnel.last_activity = now;
            return EgressIpOutcome::SendPtb(ptb, tunnel.header);
        }
        return EgressIpOutcome::None;
    }
    tunnel.last_activity = now;
    if let Some(tun) = &shared.tun {
        if tun_send.is_full() {
            flush_tun_send_nonblocking(tun, tun_send, metrics);
        }
        tun_send.push(payload);
    }
    EgressIpOutcome::None
}

fn send_client_ip_ptb(
    client: &mut ClientConnection,
    metrics: &ShardMetrics,
    discover_pmtu: bool,
    stream_id: u64,
    header: &datagram::DatagramHeader,
    ptb: &[u8],
) {
    if client.native_datagrams() {
        if client.quic.is_dgram_send_queue_full() {
            return;
        }
        let encoded = header.encode_bytes(ptb);
        if client
            .migrated_max_dgram_payload(discover_pmtu)
            .is_some_and(|cap| encoded.len() > cap)
        {
            return;
        }
        if client.quic.dgram_send_buf(encoded).is_ok() {
            metrics.record_icmp_ptb_to_client(1);
        }
    } else if client.queue_datagram_capsule(stream_id, ptb) {
        metrics.record_icmp_ptb_to_client(1);
    }
}

/// Inline reads still borrow the device buffer. Cross-shard packets already
/// own their HTTP Datagram framing, including the zero Context ID.
enum TunPacket<'a> {
    Local(&'a [u8]),
    Forwarded(Bytes),
}

impl TunPacket<'_> {
    fn payload(&self, header: &datagram::DatagramHeader) -> Option<&[u8]> {
        match self {
            Self::Local(packet) => Some(packet),
            Self::Forwarded(wire) => wire.strip_prefix(header.as_bytes()),
        }
    }

    fn into_wire(self, header: &datagram::DatagramHeader) -> Bytes {
        match self {
            Self::Local(packet) => header.encode_bytes(packet),
            Self::Forwarded(wire) => wire,
        }
    }
}

impl Shard {
    /// Replay bounded setup-time native input only after the initial request
    /// body has been read and validated, and only if that request is still open.
    pub(super) fn relay_early_udp_datagrams(
        tunnel: &mut UdpTunnel,
        early_datagrams: crate::tunnel::udp::EarlyUdpDatagrams,
        metrics: &ShardMetrics,
    ) {
        let count = early_datagrams.len();
        let bytes = early_datagrams.bytes();
        for payload in early_datagrams.into_payloads() {
            if tunnel.stage_to_target(payload)
                && let Err(error) = tunnel.flush_to_target_with_metrics(metrics)
            {
                debug!(stream_id = tunnel.stream_id, %error, "failed to flush early UDP datagrams");
            }
        }
        if tunnel.has_staged()
            && let Err(error) = tunnel.flush_to_target_with_metrics(metrics)
        {
            debug!(stream_id = tunnel.stream_id, %error, "failed to flush early UDP datagrams");
        }
        if count > 0 {
            debug!(
                stream_id = tunnel.stream_id,
                datagrams = count,
                bytes,
                "relayed buffered early UDP datagrams"
            );
        }
    }

    pub(super) fn relay_early_bound_udp_datagrams(
        tunnel: &mut UdpTunnel,
        early_datagrams: crate::tunnel::udp::EarlyUdpDatagrams,
        metrics: &ShardMetrics,
    ) {
        let now = Instant::now();
        for payload in early_datagrams.into_payloads() {
            let _ = Self::relay_bound_udp_egress(tunnel, 0, &payload, now, metrics);
        }
    }

    /// Forward one outbound `CONNECT-UDP Bind` datagram payload (after Context ID).
    /// Returns `false` when the protocol state requires aborting the request stream.
    pub(super) fn relay_bound_udp_egress(
        tunnel: &mut UdpTunnel,
        context_id: u64,
        payload_after_context: &[u8],
        now: Instant,
        metrics: &ShardMetrics,
    ) -> bool {
        let Some(bound) = tunnel.bound.as_deref() else {
            return true;
        };
        match bound.contexts.resolve_egress(
            context_id,
            payload_after_context,
            capsules::MAX_UDP_PAYLOAD,
            decode_uncompressed_payload,
            |peer| bound.policy.is_allowed_socket(peer),
            |is_v4| bound.supports_family(is_v4),
        ) {
            EgressDecision::Forward { peer, udp_payload } => {
                tunnel.last_activity = now;
                match bound.try_send_to(peer, udp_payload) {
                    Ok(()) => {}
                    Err(error) if crate::net::target_udp::is_message_too_large(&error) => {
                        metrics.record_udp_target_send_oversize(1);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(error) => {
                        debug!(stream_id = tunnel.stream_id, %peer, %error, "bound UDP send_to failed");
                    }
                }
                true
            }
            EgressDecision::DropPolicy => {
                metrics.record_udp_bind_policy_drop(1);
                true
            }
            EgressDecision::DropMalformedPayload | EgressDecision::DropUnknownContext => true,
            EgressDecision::AbortStream => false,
        }
    }

    fn abort_bound_udp_stream(client: &mut ClientConnection, stream_id: u64, code: u64) {
        client
            .streams
            .remove::<crate::tunnel::udp::PendingUdpTunnel>(&stream_id);
        client.streams.remove::<UdpTunnel>(&stream_id);
        client.remove_capsule_stream(stream_id);
        client.request_datagrams.remove(&stream_id);
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, code);
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Write, code);
    }

    /// Relay QUIC DATAGRAMs from clients to target UDP sockets and TUN device.
    ///
    /// A connection only has datagrams to hand over after receiving a packet,
    /// which is exactly what puts it in `dirty`.
    pub(super) fn relay_client_datagrams(&mut self, dirty: &[u64], tun_send: &mut TunSendBatch) {
        // Which tunnels have datagrams waiting to be written, so the flush at
        // the end of each connection does not have to scan all of them.
        let mut staged_udp_tunnels = std::mem::take(&mut self.stream_work);
        let mtu_policy = self.ipv6_mtu_policy();

        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };

            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                continue;
            }

            let now = Instant::now();
            let tun_mtu = self.config.ip_proxy.tun_mtu;
            let mtu_snapshot = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(client);
            staged_udp_tunnels.clear();

            loop {
                // Capsules and native QUIC datagrams share target policy,
                // context handling, source validation, and bounded forwarding.
                let (wire, from_capsule) =
                    if let Some(capsule) = client.received_capsules.pop_front() {
                        client.received_capsule_bytes -= capsule.len();
                        (capsule, true)
                    } else {
                        match client.quic.dgram_recv_buf() {
                            Ok(dgram) => (dgram, false),
                            Err(quiche::Error::Done) => break,
                            Err(e) => {
                                debug!(%e, "dgram_recv error");
                                break;
                            }
                        }
                    };

                let (stream_id, header_len) = match datagram::decode_stream_id(&wire) {
                    Ok(header) => header,
                    Err(error) => {
                        debug!(%error, "invalid datagram stream association");
                        let _ = client.quic.close(
                            true,
                            datagram::H3_DATAGRAM_ERROR,
                            b"invalid HTTP Datagram quarter stream id",
                        );
                        break;
                    }
                };
                let native_route = if !from_capsule {
                    use crate::connection::NativeDatagramRoute;
                    let route = client.resolve_native_datagram(stream_id);
                    match route {
                        NativeDatagramRoute::Drop => continue,
                        NativeDatagramRoute::AbortRequest => {
                            for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    direction,
                                    datagram::H3_DATAGRAM_ERROR,
                                );
                            }
                            client.pending_error_responses.remove(stream_id);
                            client.streams.remove::<AwaitingAuth>(&stream_id);
                            client.streams.remove::<PendingTcpTunnel>(&stream_id);
                            client.streams.remove::<TcpTunnel>(&stream_id);
                            client.tcp_read_resumes.remove(&stream_id);
                            continue;
                        }
                        NativeDatagramRoute::Udp(_)
                        | NativeDatagramRoute::Ip(_)
                        | NativeDatagramRoute::Pending => Some(route),
                    }
                } else {
                    None
                };
                let Ok((context_id, context_len)) =
                    masque_wire::varint::decode(&wire[header_len..])
                else {
                    continue;
                };
                let payload_offset = header_len + context_len;

                // Active native UDP/IP datagrams reuse the resolved row index directly.
                if let Some(route) = native_route {
                    use crate::connection::NativeDatagramRoute;
                    match route {
                        NativeDatagramRoute::Udp(row_index) => {
                            let is_bound = client.streams.udp_at_mut(row_index).is_bound();
                            if is_bound {
                                let keep = {
                                    let payload = &wire[payload_offset..];
                                    let tunnel = client.streams.udp_at_mut(row_index);
                                    Self::relay_bound_udp_egress(
                                        tunnel,
                                        context_id,
                                        payload,
                                        now,
                                        &self.metrics,
                                    )
                                };
                                if !keep {
                                    Self::abort_bound_udp_stream(
                                        client,
                                        stream_id,
                                        datagram::H3_DATAGRAM_ERROR,
                                    );
                                }
                                continue;
                            }
                            if context_id != 0 {
                                continue;
                            }
                            let tunnel = client.streams.udp_at_mut(row_index);
                            if !tunnel.in_flush_list {
                                tunnel.in_flush_list = true;
                                staged_udp_tunnels.push(stream_id);
                            }
                            if tunnel
                                .stage_to_target(advance_datagram_payload(wire, payload_offset))
                                && let Err(e) =
                                    tunnel.flush_to_target_with_metrics_at(&self.metrics, now)
                            {
                                debug!(stream_id, %e, "send to target failed");
                            }
                            continue;
                        }
                        NativeDatagramRoute::Ip(row_index) => {
                            if context_id != 0 {
                                continue;
                            }
                            let outcome = {
                                let payload = &wire[payload_offset..];
                                let tunnel = client.streams.ip_at_mut(row_index);
                                stage_validated_ip_to_tun(
                                    &self.shared,
                                    &self.metrics,
                                    tunnel,
                                    payload,
                                    stream_id,
                                    now,
                                    tun_mtu,
                                    mtu_snapshot,
                                    mtu_policy,
                                    tun_send,
                                )
                            };
                            match outcome {
                                EgressIpOutcome::None => {}
                                EgressIpOutcome::SendPtb(ptb, header) => {
                                    send_client_ip_ptb(
                                        client,
                                        &self.metrics,
                                        mtu_policy.discover_pmtu,
                                        stream_id,
                                        &header,
                                        &ptb,
                                    );
                                }
                                EgressIpOutcome::AbortIpv6Mtu => {
                                    Self::abort_ip_tunnel(
                                        &self.shared,
                                        client,
                                        stream_id,
                                        *index,
                                        quiche::h3::WireErrorCode::ConnectError,
                                    );
                                }
                            }
                            continue;
                        }
                        NativeDatagramRoute::Pending => {}
                        NativeDatagramRoute::Drop | NativeDatagramRoute::AbortRequest => {
                            unreachable!()
                        }
                    }
                } else {
                    // Check UDP tunnels first. Datagrams are staged and written
                    // as a batch once the connection's queue is drained, so a
                    // client burst costs one syscall rather than one per datagram.
                    if let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id) {
                        if tunnel.is_bound() {
                            let keep = Self::relay_bound_udp_egress(
                                tunnel,
                                context_id,
                                &wire[payload_offset..],
                                now,
                                &self.metrics,
                            );
                            if !keep {
                                Self::abort_bound_udp_stream(
                                    client,
                                    stream_id,
                                    quiche::h3::WireErrorCode::MessageError as u64,
                                );
                            }
                            continue;
                        }
                        if context_id != 0 {
                            continue;
                        }
                        if !tunnel.in_flush_list {
                            tunnel.in_flush_list = true;
                            staged_udp_tunnels.push(stream_id);
                        }
                        // A full stage is written straight away so a long burst
                        // does not grow the staging buffer without bound.
                        if tunnel.stage_to_target(advance_datagram_payload(wire, payload_offset))
                            && let Err(e) =
                                tunnel.flush_to_target_with_metrics_at(&self.metrics, now)
                        {
                            debug!(stream_id, %e, "send to target failed");
                        }
                        continue;
                    }

                    if context_id != 0 {
                        continue;
                    }
                    // Check IP tunnels — validate source and destination before TUN.
                    let outcome = {
                        let payload = &wire[payload_offset..];
                        client
                            .streams
                            .get_mut::<IpTunnel>(&stream_id)
                            .map(|tunnel| {
                                stage_validated_ip_to_tun(
                                    &self.shared,
                                    &self.metrics,
                                    tunnel,
                                    payload,
                                    stream_id,
                                    now,
                                    tun_mtu,
                                    mtu_snapshot,
                                    mtu_policy,
                                    tun_send,
                                )
                            })
                    };
                    if let Some(outcome) = outcome {
                        match outcome {
                            EgressIpOutcome::None => {}
                            EgressIpOutcome::SendPtb(ptb, header) => {
                                send_client_ip_ptb(
                                    client,
                                    &self.metrics,
                                    mtu_policy.discover_pmtu,
                                    stream_id,
                                    &header,
                                    &ptb,
                                );
                            }
                            EgressIpOutcome::AbortIpv6Mtu => {
                                Self::abort_ip_tunnel(
                                    &self.shared,
                                    client,
                                    stream_id,
                                    *index,
                                    quiche::h3::WireErrorCode::ConnectError,
                                );
                            }
                        }
                        continue;
                    }
                }

                let payload = &wire[payload_offset..];
                if client
                    .streams
                    .get::<crate::tunnel::udp::PendingUdpTunnel>(&stream_id)
                    .is_some_and(crate::tunnel::udp::PendingUdpTunnel::is_bound_wildcard)
                {
                    if context_id == 0 {
                        Self::abort_bound_udp_stream(
                            client,
                            stream_id,
                            datagram::H3_DATAGRAM_ERROR,
                        );
                    }
                    continue;
                }
                if context_id != 0 {
                    continue;
                }
                match client.buffer_early_udp_datagram(stream_id, payload) {
                    EarlyUdpDatagramResult::Buffered => {
                        debug!(
                            stream_id,
                            bytes = payload.len(),
                            "buffered early UDP datagram"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::CapacityExceeded => {
                        debug!(
                            stream_id,
                            bytes = payload.len(),
                            "early UDP datagram buffer full, dropping packet"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::UnknownTunnel => {}
                }

                debug!(stream_id, "datagram for unknown tunnel");
            }

            // The queue is drained, so whatever is still staged is a complete
            // burst and can go out in one syscall per tunnel.
            for stream_id in &staged_udp_tunnels {
                let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(stream_id) else {
                    continue;
                };
                tunnel.in_flush_list = false;
                if !tunnel.has_staged() {
                    continue;
                }
                if let Err(e) = tunnel.flush_to_target_with_metrics_at(&self.metrics, now) {
                    debug!(stream_id, %e, "send to target failed");
                }
            }
        }

        staged_udp_tunnels.clear();
        self.stream_work = staged_udp_tunnels;
    }

    /// Relay QUIC DATAGRAMs and HTTP Capsules from clients to target UDP sockets
    /// and the TUN device using `io_uring` `TargetSendPool` submissions.
    #[cfg(target_os = "linux")]
    pub(super) fn relay_client_datagrams_uring(
        &mut self,
        dirty: &[u64],
        uring: &mut crate::net::quic_uring::ShardUring,
        std_socket: &std::net::UdpSocket,
        stage_buf: &mut Vec<Bytes>,
        tun_send: &mut TunSendBatch,
    ) {
        let mut staged_udp_tunnels = std::mem::take(&mut self.stream_work);
        let mtu_policy = self.ipv6_mtu_policy();

        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };

            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                continue;
            }

            let now = Instant::now();
            let tun_mtu = self.config.ip_proxy.tun_mtu;
            let mtu_snapshot = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(client);
            staged_udp_tunnels.clear();

            loop {
                let (wire, from_capsule) =
                    if let Some(capsule) = client.received_capsules.pop_front() {
                        client.received_capsule_bytes -= capsule.len();
                        (capsule, true)
                    } else {
                        match client.quic.dgram_recv_buf() {
                            Ok(dgram) => (dgram, false),
                            Err(quiche::Error::Done) => break,
                            Err(e) => {
                                debug!(%e, "dgram_recv error");
                                break;
                            }
                        }
                    };

                let (stream_id, header_len) = match datagram::decode_stream_id(&wire) {
                    Ok(header) => header,
                    Err(error) => {
                        debug!(%error, "invalid datagram stream association");
                        let _ = client.quic.close(
                            true,
                            datagram::H3_DATAGRAM_ERROR,
                            b"invalid HTTP Datagram quarter stream id",
                        );
                        break;
                    }
                };
                let native_route = if !from_capsule {
                    use crate::connection::NativeDatagramRoute;
                    let route = client.resolve_native_datagram(stream_id);
                    match route {
                        NativeDatagramRoute::Drop => continue,
                        NativeDatagramRoute::AbortRequest => {
                            for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    direction,
                                    datagram::H3_DATAGRAM_ERROR,
                                );
                            }
                            client.pending_error_responses.remove(stream_id);
                            client.streams.remove::<AwaitingAuth>(&stream_id);
                            client.streams.remove::<PendingTcpTunnel>(&stream_id);
                            client.streams.remove::<TcpTunnel>(&stream_id);
                            client.tcp_read_resumes.remove(&stream_id);
                            continue;
                        }
                        NativeDatagramRoute::Udp(_)
                        | NativeDatagramRoute::Ip(_)
                        | NativeDatagramRoute::Pending => Some(route),
                    }
                } else {
                    None
                };
                let Ok((context_id, context_len)) =
                    masque_wire::varint::decode(&wire[header_len..])
                else {
                    continue;
                };
                let payload_offset = header_len + context_len;

                if let Some(route) = native_route {
                    use crate::connection::NativeDatagramRoute;
                    match route {
                        NativeDatagramRoute::Udp(row_index) => {
                            let is_bound = client.streams.udp_at_mut(row_index).is_bound();
                            if is_bound {
                                let keep = {
                                    let payload = &wire[payload_offset..];
                                    let tunnel = client.streams.udp_at_mut(row_index);
                                    Self::relay_bound_udp_egress(
                                        tunnel,
                                        context_id,
                                        payload,
                                        now,
                                        &self.metrics,
                                    )
                                };
                                if !keep {
                                    Self::abort_bound_udp_stream(
                                        client,
                                        stream_id,
                                        datagram::H3_DATAGRAM_ERROR,
                                    );
                                }
                                continue;
                            }
                            if context_id != 0 {
                                continue;
                            }
                            let tunnel = client.streams.udp_at_mut(row_index);
                            if !tunnel.in_flush_list {
                                tunnel.in_flush_list = true;
                                staged_udp_tunnels.push(stream_id);
                            }
                            if tunnel
                                .stage_to_target(advance_datagram_payload(wire, payload_offset))
                            {
                                tunnel.take_staged_into(now, stage_buf);
                                uring.enqueue_target_udp_batch(
                                    tunnel.send_socket_arc(),
                                    *index,
                                    stream_id,
                                    tunnel.udp_gso_enabled(),
                                    stage_buf,
                                    std_socket,
                                    &self.metrics,
                                );
                            }
                            continue;
                        }
                        NativeDatagramRoute::Ip(row_index) => {
                            if context_id != 0 {
                                continue;
                            }
                            let outcome = {
                                let payload = &wire[payload_offset..];
                                let tunnel = client.streams.ip_at_mut(row_index);
                                stage_validated_ip_to_tun(
                                    &self.shared,
                                    &self.metrics,
                                    tunnel,
                                    payload,
                                    stream_id,
                                    now,
                                    tun_mtu,
                                    mtu_snapshot,
                                    mtu_policy,
                                    tun_send,
                                )
                            };
                            match outcome {
                                EgressIpOutcome::None => {}
                                EgressIpOutcome::SendPtb(ptb, header) => {
                                    send_client_ip_ptb(
                                        client,
                                        &self.metrics,
                                        mtu_policy.discover_pmtu,
                                        stream_id,
                                        &header,
                                        &ptb,
                                    );
                                }
                                EgressIpOutcome::AbortIpv6Mtu => {
                                    Self::abort_ip_tunnel(
                                        &self.shared,
                                        client,
                                        stream_id,
                                        *index,
                                        quiche::h3::WireErrorCode::ConnectError,
                                    );
                                }
                            }
                            continue;
                        }
                        NativeDatagramRoute::Pending => {}
                        NativeDatagramRoute::Drop | NativeDatagramRoute::AbortRequest => {
                            unreachable!()
                        }
                    }
                } else {
                    if let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id) {
                        if tunnel.is_bound() {
                            let keep = Self::relay_bound_udp_egress(
                                tunnel,
                                context_id,
                                &wire[payload_offset..],
                                now,
                                &self.metrics,
                            );
                            if !keep {
                                Self::abort_bound_udp_stream(
                                    client,
                                    stream_id,
                                    quiche::h3::WireErrorCode::MessageError as u64,
                                );
                            }
                            continue;
                        }
                        if context_id != 0 {
                            continue;
                        }
                        if !tunnel.in_flush_list {
                            tunnel.in_flush_list = true;
                            staged_udp_tunnels.push(stream_id);
                        }
                        if tunnel.stage_to_target(advance_datagram_payload(wire, payload_offset)) {
                            tunnel.take_staged_into(now, stage_buf);
                            uring.enqueue_target_udp_batch(
                                tunnel.send_socket_arc(),
                                *index,
                                stream_id,
                                tunnel.udp_gso_enabled(),
                                stage_buf,
                                std_socket,
                                &self.metrics,
                            );
                        }
                        continue;
                    }

                    if context_id != 0 {
                        continue;
                    }
                    let outcome = {
                        let payload = &wire[payload_offset..];
                        client
                            .streams
                            .get_mut::<IpTunnel>(&stream_id)
                            .map(|tunnel| {
                                stage_validated_ip_to_tun(
                                    &self.shared,
                                    &self.metrics,
                                    tunnel,
                                    payload,
                                    stream_id,
                                    now,
                                    tun_mtu,
                                    mtu_snapshot,
                                    mtu_policy,
                                    tun_send,
                                )
                            })
                    };
                    if let Some(outcome) = outcome {
                        match outcome {
                            EgressIpOutcome::None => {}
                            EgressIpOutcome::SendPtb(ptb, header) => {
                                send_client_ip_ptb(
                                    client,
                                    &self.metrics,
                                    mtu_policy.discover_pmtu,
                                    stream_id,
                                    &header,
                                    &ptb,
                                );
                            }
                            EgressIpOutcome::AbortIpv6Mtu => {
                                Self::abort_ip_tunnel(
                                    &self.shared,
                                    client,
                                    stream_id,
                                    *index,
                                    quiche::h3::WireErrorCode::ConnectError,
                                );
                            }
                        }
                        continue;
                    }
                }

                let payload = &wire[payload_offset..];
                if client
                    .streams
                    .get::<crate::tunnel::udp::PendingUdpTunnel>(&stream_id)
                    .is_some_and(crate::tunnel::udp::PendingUdpTunnel::is_bound_wildcard)
                {
                    if context_id == 0 {
                        Self::abort_bound_udp_stream(
                            client,
                            stream_id,
                            datagram::H3_DATAGRAM_ERROR,
                        );
                    }
                    continue;
                }
                if context_id != 0 {
                    continue;
                }
                match client.buffer_early_udp_datagram(stream_id, payload) {
                    EarlyUdpDatagramResult::Buffered => {
                        debug!(
                            stream_id,
                            bytes = payload.len(),
                            "buffered early UDP datagram"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::CapacityExceeded => {
                        debug!(
                            stream_id,
                            bytes = payload.len(),
                            "early UDP datagram buffer full, dropping packet"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::UnknownTunnel => {}
                }

                debug!(stream_id, "datagram for unknown tunnel");
            }

            for stream_id in &staged_udp_tunnels {
                let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(stream_id) else {
                    continue;
                };
                tunnel.in_flush_list = false;
                if !tunnel.has_staged() {
                    continue;
                }
                tunnel.take_staged_into(now, stage_buf);
                uring.enqueue_target_udp_batch(
                    tunnel.send_socket_arc(),
                    *index,
                    *stream_id,
                    tunnel.udp_gso_enabled(),
                    stage_buf,
                    std_socket,
                    &self.metrics,
                );
            }
        }

        staged_udp_tunnels.clear();
        self.stream_work = staged_udp_tunnels;
    }

    /// Forward a bounded batch of target responses before servicing other events.
    pub(super) fn relay_target_datagrams(&mut self, first: UdpResponse) {
        self.relay_target_datagrams_bounded(first, usize::MAX);
    }

    /// Forward target responses up to both `MAX_UDP_RESPONSES_PER_ROUND` batches
    /// and `max_datagrams` total datagrams.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(super) fn relay_target_datagrams_bounded(
        &mut self,
        first: UdpResponse,
        max_datagrams: usize,
    ) {
        let mut first = Some(first);
        let now = Instant::now();
        let mut delivered_datagrams = 0usize;

        for _ in 0..MAX_UDP_RESPONSES_PER_ROUND {
            if delivered_datagrams >= max_datagrams {
                break;
            }
            let Some(batch) = first
                .take()
                .or_else(|| self.udp_response_rx.try_recv().ok())
            else {
                break;
            };
            let mut queue_full = false;
            let discover_pmtu = self.ipv6_mtu_policy().discover_pmtu;
            if let Some(client) = self.connections.get_mut(&batch.connection_index) {
                let native = client.native_datagrams();
                let max_migrated_dgram = client.migrated_max_dgram_payload(discover_pmtu);
                if let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&batch.stream_id) {
                    let response_payload = match batch.payload {
                        Ok(payload) => payload,
                        Err(error) => {
                            self.dirty.mark(batch.connection_index);
                            debug!(stream_id = batch.stream_id, %error, "target recv failed");
                            Self::reset_udp_stream(client, batch.stream_id);
                            continue;
                        }
                    };
                    match response_payload {
                        crate::server::udp_response::UdpResponsePayload::Connected(datagrams) => {
                            self.dirty.mark(batch.connection_index);
                            tunnel.last_activity = now;
                            let datagram_count = datagrams.len();
                            delivered_datagrams =
                                delivered_datagrams.saturating_add(datagram_count);
                            let mut oversize = 0;
                            for (index, datagram) in datagrams.into_packets().enumerate() {
                                if !native {
                                    if let Ok(decoded) = datagram::decode_ref(&datagram)
                                        && !client.queue_datagram_capsule(
                                            batch.stream_id,
                                            decoded.payload,
                                        )
                                    {
                                        self.metrics.record_datagram_queue_drop(1);
                                    }
                                    continue;
                                }
                                if max_migrated_dgram.is_some_and(|cap| datagram.len() > cap) {
                                    oversize += 1;
                                    continue;
                                }
                                match client.quic.dgram_send_buf(datagram) {
                                    Ok(()) => {}
                                    // The send queue is full: stop draining and let the
                                    // flush at the end of the loop make room.
                                    Err(quiche::Error::Done) => {
                                        queue_full = true;
                                        self.metrics
                                            .record_datagram_queue_drop(datagram_count - index);
                                        break;
                                    }
                                    Err(quiche::Error::BufferTooShort) => oversize += 1,
                                    Err(e) => {
                                        debug!(
                                            stream_id = batch.stream_id,
                                            %e,
                                            "dgram_send failed"
                                        );
                                    }
                                }
                            }
                            self.metrics.record_udp_quic_oversize(oversize);
                        }
                        crate::server::udp_response::UdpResponsePayload::Bound {
                            peer,
                            payload,
                        } => {
                            let decision = {
                                let Some(bound) = tunnel.bound.as_deref() else {
                                    continue;
                                };
                                bound
                                    .contexts
                                    .resolve_ingress(peer, |p| bound.policy.is_allowed_socket(p))
                            };
                            let (context_id, uncompressed_peer) = match decision {
                                IngressDecision::ForwardCompressed { context_id } => {
                                    (context_id, None)
                                }
                                IngressDecision::ForwardUncompressed { context_id, peer } => {
                                    (context_id, Some(peer))
                                }
                                IngressDecision::DropPolicy => {
                                    self.metrics.record_udp_bind_policy_drop(1);
                                    continue;
                                }
                                IngressDecision::DropNoContext => {
                                    self.metrics.record_udp_bind_no_context_drop(1);
                                    continue;
                                }
                            };
                            self.dirty.mark(batch.connection_index);
                            tunnel.last_activity = now;
                            delivered_datagrams = delivered_datagrams.saturating_add(1);
                            if !native {
                                if payload.len() > capsules::MAX_UDP_PAYLOAD {
                                    self.metrics.record_udp_target_oversize(1);
                                    continue;
                                }
                                if !client.queue_bound_datagram_capsule(
                                    batch.stream_id,
                                    context_id,
                                    uncompressed_peer,
                                    &payload,
                                ) {
                                    self.metrics.record_datagram_queue_drop(1);
                                }
                                continue;
                            }
                            if client.quic.is_dgram_send_queue_full() {
                                self.metrics.record_datagram_queue_drop(1);
                                break;
                            }
                            let Ok(qsid_len) =
                                masque_wire::varint::encoded_len(batch.stream_id / 4)
                            else {
                                continue;
                            };
                            let Some(bound_len) = encoded_bound_datagram_payload_len(
                                context_id,
                                uncompressed_peer,
                                payload.len(),
                            ) else {
                                self.metrics.record_udp_quic_oversize(1);
                                continue;
                            };
                            let total_len = qsid_len + bound_len;
                            if max_migrated_dgram.is_some_and(|cap| total_len > cap)
                                || client
                                    .quic
                                    .dgram_max_writable_len()
                                    .is_some_and(|max| total_len > max)
                            {
                                self.metrics.record_udp_quic_oversize(1);
                                continue;
                            }
                            let mut wire = bytes::BytesMut::with_capacity(total_len);
                            let _ =
                                masque_wire::varint::encode_to_buf(batch.stream_id / 4, &mut wire);
                            if encode_bound_datagram_payload(
                                context_id,
                                uncompressed_peer,
                                &payload,
                                &mut wire,
                            )
                            .is_err()
                            {
                                self.metrics.record_udp_quic_oversize(1);
                                continue;
                            }
                            match client.quic.dgram_send_buf(wire.freeze()) {
                                Ok(()) => {}
                                Err(quiche::Error::Done) => {
                                    self.metrics.record_datagram_queue_drop(1);
                                    break;
                                }
                                Err(quiche::Error::BufferTooShort) => {
                                    self.metrics.record_udp_quic_oversize(1);
                                }
                                Err(e) => {
                                    debug!(
                                        stream_id = batch.stream_id,
                                        %e,
                                        "dgram_send failed"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            if queue_full {
                break;
            }
        }
    }

    /// A dead target receiver cannot leave a send-only CONNECT-UDP tunnel.
    /// Reset this stream (not its connection) so the client can reconnect;
    /// removing capsule state releases queued output and its shared budget.
    pub(super) fn reset_udp_stream(client: &mut ClientConnection, stream_id: u64) {
        client.streams.remove::<UdpTunnel>(&stream_id);
        client.remove_capsule_stream(stream_id);
        let error = quiche::h3::WireErrorCode::ConnectError as u64;
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, error);
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Write, error);
    }

    /// Dispatch a bounded TUN read batch without holding the routing lock
    /// while sending or modifying QUIC connections.
    pub(super) fn dispatch_tun_batch(
        &mut self,
        batch: &TunRecvBatch,
        segments: usize,
        pending: &mut [PendingTunBatch],
        tun_send: &mut TunSendBatch,
    ) {
        let now = Instant::now();
        for (index, target) in self
            .shared
            .tun_targets(&mut self.routing_snapshot, batch, segments)
            .into_iter()
            .enumerate()
        {
            let (Some(target), Some(packet)) = (target, batch.packet(index)) else {
                continue;
            };
            match target {
                RouteTarget::Http3 { owner, shard } if shard == self.index => {
                    self.relay_local_tun_packet(owner, TunPacket::Local(packet), now, tun_send);
                }
                RouteTarget::Http3 { owner, shard } => stage_forwarded_tun_packet(
                    &self.shared.tun_slots,
                    shard,
                    owner,
                    packet,
                    pending,
                    |dropped_shard, count| self.shared.record_tun_queue_drop(dropped_shard, count),
                ),
                RouteTarget::Http2 { route, .. } => relay_http2_tun_packet(&route, packet),
            }
        }
        flush_pending_tun_batches(&self.shared.tun_tx, pending, |dropped_shard, count| {
            self.shared.record_tun_queue_drop(dropped_shard, count);
        });
    }

    /// Drain no more than one device batch worth of packets per loop round.
    /// Retain the remainder with its permits if several batches were ready.
    pub(super) fn handle_forwarded_tun(
        &mut self,
        batch: ForwardedTunBatch,
        tun_send: &mut TunSendBatch,
    ) -> Option<ForwardedTunBatch> {
        let now = Instant::now();
        let tun_rx = &mut self.tun_rx;
        let connections = &mut self.connections;
        let dirty = &mut self.dirty;
        let metrics = &self.metrics;
        let shared = &self.shared;
        let config = &self.config;
        let max_datagram_size = self.max_datagram_size;
        super::tun_dispatch::drain_forwarded_batches(
            batch,
            MAX_TUN_RECV_BATCH,
            || tun_rx.try_recv().ok(),
            |(owner, packet)| {
                let mtu_policy =
                    super::shard_tunnels::Ipv6MtuPolicy::from_config(config, max_datagram_size);
                match relay_tun_packet_to_connection(
                    connections,
                    dirty,
                    metrics,
                    config.ip_proxy.tun_mtu,
                    mtu_policy,
                    owner,
                    TunPacket::Forwarded(packet),
                    now,
                ) {
                    TunRelayOutcome::None => {}
                    TunRelayOutcome::SendPtb(ptb) => {
                        if let Some(tun) = &shared.tun {
                            if tun_send.is_full() {
                                flush_tun_send_nonblocking(tun, tun_send, metrics);
                            }
                            tun_send.push(&ptb);
                            metrics.record_icmp_ptb_to_tun(1);
                        }
                    }
                    TunRelayOutcome::AbortIpv6Mtu => {
                        if let Some(client) = connections.get_mut(&owner.conn_id) {
                            warn!(
                                stream_id = owner.stream_id,
                                "aborting IPv6 CONNECT-IP tunnel during TUN relay: native QUIC DATAGRAM MTU below 1280"
                            );
                            Self::abort_ip_tunnel(
                                shared,
                                client,
                                owner.stream_id,
                                owner.conn_id,
                                quiche::h3::WireErrorCode::ConnectError,
                            );
                            dirty.mark(owner.conn_id);
                        }
                    }
                }
            },
        )
    }

    fn relay_local_tun_packet(
        &mut self,
        owner: TunnelOwner,
        pkt: TunPacket<'_>,
        now: Instant,
        tun_send: &mut TunSendBatch,
    ) {
        match self.relay_local_tun_packet_inner(owner, pkt, now) {
            TunRelayOutcome::None => {}
            TunRelayOutcome::SendPtb(ptb) => {
                if let Some(tun) = &self.shared.tun {
                    if tun_send.is_full() {
                        flush_tun_send_nonblocking(tun, tun_send, &self.metrics);
                    }
                    tun_send.push(&ptb);
                    self.metrics.record_icmp_ptb_to_tun(1);
                }
            }
            TunRelayOutcome::AbortIpv6Mtu => {
                if let Some(client) = self.connections.get_mut(&owner.conn_id) {
                    warn!(
                        stream_id = owner.stream_id,
                        "aborting IPv6 CONNECT-IP tunnel during TUN relay: native QUIC DATAGRAM MTU below 1280"
                    );
                    Self::abort_ip_tunnel(
                        &self.shared,
                        client,
                        owner.stream_id,
                        owner.conn_id,
                        quiche::h3::WireErrorCode::ConnectError,
                    );
                    self.dirty.mark(owner.conn_id);
                }
            }
        }
    }

    fn relay_local_tun_packet_inner(
        &mut self,
        owner: TunnelOwner,
        pkt: TunPacket<'_>,
        now: Instant,
    ) -> TunRelayOutcome {
        let mtu_policy =
            super::shard_tunnels::Ipv6MtuPolicy::from_config(&self.config, self.max_datagram_size);
        relay_tun_packet_to_connection(
            &mut self.connections,
            &mut self.dirty,
            &self.metrics,
            self.config.ip_proxy.tun_mtu,
            mtu_policy,
            owner,
            pkt,
            now,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn relay_tun_packet_to_connection(
    connections: &mut FxHashMap<u64, ClientConnection>,
    dirty: &mut DirtySet,
    metrics: &ShardMetrics,
    tun_mtu: usize,
    mtu_policy: super::shard_tunnels::Ipv6MtuPolicy,
    owner: TunnelOwner,
    pkt: TunPacket<'_>,
    now: Instant,
) -> TunRelayOutcome {
    let Some(client) = connections.get_mut(&owner.conn_id) else {
        return TunRelayOutcome::None;
    };

    if !client.native_datagrams() {
        let max_inner_mtu = client
            .capsule_streams
            .get(&owner.stream_id)
            .map_or(tun_mtu, |stream| stream.max_payload);
        let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&owner.stream_id) else {
            return TunRelayOutcome::None;
        };
        let Some(payload) = pkt.payload(&tunnel.header) else {
            return TunRelayOutcome::None;
        };
        if !super::tun_dispatch::validate_tun_ip_packet(
            payload,
            &tunnel.assigned_addrs,
            &tunnel.ip_policy,
            &tunnel.scope,
            owner.stream_id,
            "http3",
        ) {
            return TunRelayOutcome::None;
        }
        if payload.len() > max_inner_mtu {
            metrics.record_ip_tunnel_oversize(1);
            if let Ok(ptb) = crate::icmp::build_packet_too_big(
                payload,
                max_inner_mtu,
                tun_mtu,
                crate::icmp::reverse_ptb_source(payload),
            ) && tunnel.ingress_ptb_limiter.try_take(now)
            {
                tunnel.last_activity = now;
                return TunRelayOutcome::SendPtb(ptb);
            }
            return TunRelayOutcome::None;
        }
        tunnel.last_activity = now;
        dirty.mark(owner.conn_id);
        if !client.queue_datagram_capsule(owner.stream_id, payload) {
            metrics.record_datagram_queue_drop(1);
        }
        return TunRelayOutcome::None;
    }

    let mtu_snapshot = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(client);
    let queue_full = client.quic.is_dgram_send_queue_full();
    let wire = {
        let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&owner.stream_id) else {
            return TunRelayOutcome::None;
        };
        let has_ipv6 = tunnel.assigned_addrs.iter().any(std::net::IpAddr::is_ipv6);
        let probe_deadline_expired = tunnel.ipv6_mtu_probe_started.is_some_and(|started| {
            now.saturating_duration_since(started) >= mtu_policy.probe_timeout
        });
        let (writable_mtu, mtu_status) = mtu_snapshot.classify(
            has_ipv6,
            tunnel.header.len(),
            mtu_policy,
            probe_deadline_expired,
        );
        match mtu_status {
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient => {
                tunnel.ipv6_mtu_probe_started = None;
            }
            crate::tunnel::ip_mtu::Ipv6MtuStatus::Probing => {
                tunnel.ipv6_mtu_probe_started.get_or_insert(now);
            }
            crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedInsufficient => {
                return TunRelayOutcome::AbortIpv6Mtu;
            }
        }
        let Some(payload) = pkt.payload(&tunnel.header) else {
            return TunRelayOutcome::None;
        };
        if !super::tun_dispatch::validate_tun_ip_packet(
            payload,
            &tunnel.assigned_addrs,
            &tunnel.ip_policy,
            &tunnel.scope,
            owner.stream_id,
            "http3",
        ) {
            return TunRelayOutcome::None;
        }
        let Some(max_inner_mtu) = writable_mtu else {
            return TunRelayOutcome::None;
        };
        if payload.len() > max_inner_mtu {
            metrics.record_ip_tunnel_oversize(1);
            if mtu_status == crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient
                && let Ok(ptb) = crate::icmp::build_packet_too_big(
                    payload,
                    max_inner_mtu,
                    tun_mtu,
                    crate::icmp::reverse_ptb_source(payload),
                )
                && tunnel.ingress_ptb_limiter.try_take(now)
            {
                tunnel.last_activity = now;
                return TunRelayOutcome::SendPtb(ptb);
            }
            return TunRelayOutcome::None;
        }
        if queue_full {
            metrics.record_datagram_queue_drop(1);
            return TunRelayOutcome::None;
        }
        tunnel.last_activity = now;
        pkt.into_wire(&tunnel.header)
    };

    dirty.mark(owner.conn_id);
    match client.quic.dgram_send_buf(wire) {
        Ok(()) => {}
        Err(quiche::Error::Done) => metrics.record_datagram_queue_drop(1),
        Err(quiche::Error::BufferTooShort) => metrics.record_ip_tunnel_oversize(1),
        Err(e) => {
            debug!(
                stream_id = owner.stream_id,
                %e,
                "dgram_send for TUN packet failed"
            );
        }
    }
    TunRelayOutcome::None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_tun_reuses_wire_and_capsules_only_get_ip_payload() {
        for id in [0, 252, 256, 65536, (1 << 62) - 4] {
            let header = datagram::DatagramHeader::new(id).unwrap();
            let ip = &[0x45; 1280];
            let wire = Bytes::from(header.encode(ip));
            let ptr = wire.as_ptr();
            let packet = TunPacket::Forwarded(wire);
            assert_eq!(packet.payload(&header), Some(ip.as_slice()));
            let sent = packet.into_wire(&header);
            assert_eq!(sent.as_ptr(), ptr);
            assert_eq!(sent, TunPacket::Local(ip).into_wire(&header));
        }
    }

    #[tokio::test]
    async fn udp_receive_failure_releases_tunnel_and_capsule_resources() {
        let local = "127.0.0.1:10000".parse().unwrap();
        let peer = "127.0.0.1:10001".parse().unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let id = [0xaa; CONN_ID_LEN];
        let quic = quiche::connect_with_buffer_factory(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&id),
            local,
            peer,
            &mut config,
        )
        .unwrap();
        let metrics = Metrics::new(false)
            .register_listener(local, "http3", "none", 1, false, false)
            .remove(0);
        let mut client = ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            id,
            ResolverBudget::default().connection(),
        );
        let mut tunnel = UdpTunnel::new(0, peer).await.unwrap();
        let socket = Arc::downgrade(tunnel.socket.as_ref().unwrap());
        let task = tokio::spawn(std::future::pending());
        let abort = task.abort_handle();
        tunnel.recv_task = Some(task);
        client.streams.insert(0, tunnel);
        client
            .streams
            .insert(4, UdpTunnel::new(4, peer).await.unwrap());
        for stream in [0, 4] {
            client.capsule_streams.insert(
                stream,
                capsules::CapsuleStream::new(capsules::MAX_UDP_PAYLOAD),
            );
            client.capsule_readable.insert(stream);
            client.finished_capsules.push(stream);
            assert!(client.queue_capsule_bytes(stream, vec![0; 1024]));
        }
        Shard::reset_udp_stream(&mut client, 0);
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(socket.upgrade().is_none());
        assert!(!client.streams.get::<UdpTunnel>(&0).is_some());
        assert!(!client.capsule_streams.contains_key(&0));
        assert!(!client.capsule_readable.contains(&0));
        assert!(!client.capsule_writable.contains(&0));
        assert_eq!(client.finished_capsules, [4]);
        assert_eq!(client.capsule_send_bytes, 1024);
        assert_eq!(client.capsule_send_packets, 1);
        assert!(client.streams.get::<UdpTunnel>(&4).is_some());
        assert!(client.capsule_streams.contains_key(&4));
        assert!(!client.quic.is_closed());
    }

    #[test]
    fn advance_datagram_payload_moves_cursor_in_place_without_sharing() {
        let raw = [0x01, 0x00, 0xaa, 0xbb, 0xcc];
        let wire = Bytes::copy_from_slice(&raw);
        let base_ptr = wire.as_ptr();
        let advanced = advance_datagram_payload(wire, 2);
        assert_eq!(&advanced[..], &[0xaa, 0xbb, 0xcc]);
        assert_eq!(advanced.as_ptr(), base_ptr.wrapping_add(2));
    }

    #[test]
    fn record_tun_write_outcome_counts_backpressure_batches_without_packet_drops() {
        let metrics = Metrics::new(true);
        let shard = metrics
            .register_listener(
                "127.0.0.1:10000".parse().unwrap(),
                "http3",
                "none",
                1,
                false,
                false,
            )
            .remove(0);

        record_tun_write_outcome(Ok(crate::tun::TunWriteOutcome::Written(1280)), &shard);
        record_tun_write_outcome(
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            &shard,
        );
        let before = metrics.render();
        assert!(before.contains("masque_tun_write_backpressure_batches_total{listener=\"127.0.0.1:10000\",transport=\"http3\",auth=\"none\"} 0\n"));

        record_tun_write_outcome(Ok(crate::tun::TunWriteOutcome::Backpressured(0)), &shard);
        let after = metrics.render();
        assert!(after.contains("masque_tun_write_backpressure_batches_total{listener=\"127.0.0.1:10000\",transport=\"http3\",auth=\"none\"} 1\n"));
        assert!(after.contains("masque_packets_dropped_total{listener=\"127.0.0.1:10000\",transport=\"http3\",auth=\"none\",reason=\"tun_queue\"} 0\n"));
    }

    #[test]
    fn relay_tun_packet_native_datagram_emits_icmp_ptb_respecting_min_v6_mtu_and_rate_limit() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        fn build_v4_udp(src: Ipv4Addr, dst: Ipv4Addr, total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt
        }

        fn build_v6_udp(src: Ipv6Addr, dst: Ipv6Addr, total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src.octets());
            pkt[24..40].copy_from_slice(&dst.octets());
            pkt
        }

        let dir = crate::test_support::TempDir::new("shard-datagram-ptb");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let server_addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();

        let make_native_client = |max_udp_payload: usize| {
            let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            server_cfg
                .load_cert_chain_from_pem_file(cert.to_str().unwrap())
                .unwrap();
            server_cfg
                .load_priv_key_from_pem_file(key.to_str().unwrap())
                .unwrap();
            server_cfg
                .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
                .unwrap();
            server_cfg.set_max_recv_udp_payload_size(max_udp_payload);
            server_cfg.set_max_send_udp_payload_size(max_udp_payload);
            server_cfg.set_initial_max_data(1_000_000);
            server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
            server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
            server_cfg.set_initial_max_stream_data_uni(1_000_000);
            server_cfg.set_initial_max_streams_bidi(16);
            server_cfg.set_initial_max_streams_uni(16);
            server_cfg.enable_dgram(true, 16, 16);

            let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
            client_cfg.verify_peer(false);
            client_cfg
                .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
                .unwrap();
            client_cfg.set_max_recv_udp_payload_size(max_udp_payload);
            client_cfg.set_max_send_udp_payload_size(max_udp_payload);
            client_cfg.set_initial_max_data(1_000_000);
            client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
            client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
            client_cfg.set_initial_max_stream_data_uni(1_000_000);
            client_cfg.set_initial_max_streams_bidi(16);
            client_cfg.set_initial_max_streams_uni(16);
            client_cfg.enable_dgram(true, 16, 16);

            let scid = [0x33; CONN_ID_LEN];
            let c_scid = [0x44; CONN_ID_LEN];
            let mut server = quiche::accept_with_buf_factory(
                &quiche::ConnectionId::from_ref(&scid),
                None,
                server_addr,
                peer,
                &mut server_cfg,
            )
            .unwrap();
            let mut client = quiche::connect(
                Some("localhost"),
                &quiche::ConnectionId::from_ref(&c_scid),
                peer,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();

            let mut buf = vec![0u8; 2048];
            for _ in 0..8 {
                while let Ok((len, send_info)) = client.send(&mut buf) {
                    let _ = server.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
                while let Ok((len, send_info)) = server.send(&mut buf) {
                    let _ = client.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
                if client.is_established() && server.is_established() {
                    break;
                }
            }
            let h3_cfg = quiche::h3::Config::new().unwrap();
            let mut h3_client =
                quiche::h3::Connection::with_transport(&mut client, &h3_cfg).unwrap();
            let mut h3_server =
                quiche::h3::Connection::with_transport(&mut server, &h3_cfg).unwrap();
            for _ in 0..4 {
                while let Ok((len, send_info)) = client.send(&mut buf) {
                    let _ = server.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
                while let Ok((len, send_info)) = server.send(&mut buf) {
                    let _ = client.recv(
                        &mut buf[..len],
                        quiche::RecvInfo {
                            from: send_info.from,
                            to: send_info.to,
                        },
                    );
                }
                let _ = h3_client.poll(&mut client);
                let _ = h3_server.poll(&mut server);
            }

            let metrics = Metrics::new(true);
            let shard_metrics = metrics
                .register_listener(server_addr, "http3", "none", 1, false, false)
                .remove(0);
            let limiter = SourceAdmissionLimiter::new(4);
            let mut conn = ClientConnection::new(
                server,
                1,
                Arc::clone(&shard_metrics),
                limiter.try_acquire(peer.ip()).unwrap(),
                scid,
                ResolverBudget::default().connection(),
            );
            conn.h3 = Some(h3_server);
            assert!(conn.native_datagrams());

            let mut tunnel = IpTunnel::new_with_policy(
                0,
                crate::tunnel::ip_scope::ConnectIpScope::unscoped(),
                crate::server::TargetPolicy::new(
                    &["0.0.0.0/0".into(), "::/0".into()],
                    &["127.0.0.0/8".into(), "::1/128".into()],
                )
                .unwrap(),
            );
            tunnel.assigned_addrs = vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V6("fd00::2".parse().unwrap()),
            ];
            conn.streams.insert(0, tunnel);

            let mut connections = FxHashMap::default();
            connections.insert(1, conn);
            (connections, metrics, shard_metrics)
        };

        let owner = TunnelOwner {
            conn_id: 1,
            stream_id: 0,
        };
        let mut dirty = DirtySet::default();
        let now = Instant::now();
        let default_policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: false,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1350,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let narrow_policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: false,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1200,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };

        // 1. max_udp_payload = 1350 -> effective_h3_ip_mtu >= 1280 -> both IPv4 & IPv6 emit PTB.
        let (mut connections, metrics, shard_metrics) = make_native_client(1350);
        let max_inner = crate::tunnel::ip_mtu::effective_h3_ip_mtu(
            connections[&1].quic.dgram_max_writable_len(),
            connections[&1]
                .streams
                .get::<IpTunnel>(&0)
                .unwrap()
                .header
                .len(),
        )
        .unwrap();
        assert!((1280..1350).contains(&max_inner));

        let denied = build_v4_udp(
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            max_inner + 40,
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut connections,
                &mut dirty,
                &shard_metrics,
                1500,
                default_policy,
                owner,
                TunPacket::Local(&denied),
                now,
            ),
            TunRelayOutcome::None
        );
        assert!(
            metrics
                .render()
                .contains("reason=\"ip_tunnel_oversize\"} 0\n")
        );

        let v4_big = build_v4_udp(
            Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(10, 0, 0, 2),
            max_inner + 40,
        );
        let TunRelayOutcome::SendPtb(ptb4) = relay_tun_packet_to_connection(
            &mut connections,
            &mut dirty,
            &shard_metrics,
            1500,
            default_policy,
            owner,
            TunPacket::Local(&v4_big),
            now,
        ) else {
            panic!("IPv4 oversize must synthesize ICMP Frag Needed");
        };
        assert_eq!(&ptb4[12..16], &[10, 0, 0, 2]);
        assert_eq!(ptb4[20], crate::icmp::ICMPV4_TYPE_DEST_UNREACHABLE);
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), max_inner as u16);

        let v6_big = build_v6_udp(
            "2001:db8::9".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            max_inner + 40,
        );
        let TunRelayOutcome::SendPtb(ptb6) = relay_tun_packet_to_connection(
            &mut connections,
            &mut dirty,
            &shard_metrics,
            1500,
            default_policy,
            owner,
            TunPacket::Local(&v6_big),
            now,
        ) else {
            panic!("IPv6 oversize with MTU >= 1280 must synthesize ICMPv6 PTB");
        };
        assert_eq!(
            &ptb6[8..24],
            &"fd00::2".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(ptb6[40], crate::icmp::ICMPV6_TYPE_PACKET_TOO_BIG);
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            max_inner as u32
        );

        // Exhaust burst (remaining 6 of 8 tokens), then 9th hits limiter.
        for _ in 0..6 {
            assert!(matches!(
                relay_tun_packet_to_connection(
                    &mut connections,
                    &mut dirty,
                    &shard_metrics,
                    1500,
                    default_policy,
                    owner,
                    TunPacket::Local(&v4_big),
                    now,
                ),
                TunRelayOutcome::SendPtb(_)
            ));
        }
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut connections,
                &mut dirty,
                &shard_metrics,
                1500,
                default_policy,
                owner,
                TunPacket::Local(&v4_big),
                now,
            ),
            TunRelayOutcome::None
        );

        // 2. max_udp_payload = 1200 -> max_inner < 1280: IPv6-capable tunnel aborts per RFC 9484 §7.2,
        //    while an IPv4-only tunnel stays up and emits ICMPv4 Frag Needed using its leased IP as source.
        let (mut narrow_conns, _, narrow_metrics) = make_native_client(1200);
        let narrow_inner = crate::tunnel::ip_mtu::effective_h3_ip_mtu(
            narrow_conns[&1].quic.dgram_max_writable_len(),
            narrow_conns[&1]
                .streams
                .get::<IpTunnel>(&0)
                .unwrap()
                .header
                .len(),
        )
        .unwrap();
        assert!(narrow_inner < 1280);
        let narrow_v6 = build_v6_udp(
            "2001:db8::9".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            1280,
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut narrow_conns,
                &mut dirty,
                &narrow_metrics,
                1280,
                narrow_policy,
                owner,
                TunPacket::Local(&narrow_v6),
                now,
            ),
            TunRelayOutcome::AbortIpv6Mtu
        );
        narrow_conns
            .get_mut(&1)
            .unwrap()
            .streams
            .get_mut::<IpTunnel>(&0)
            .unwrap()
            .assigned_addrs
            .retain(IpAddr::is_ipv4);
        let narrow_v4 = build_v4_udp(
            Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(10, 0, 0, 2),
            narrow_inner + 40,
        );
        let TunRelayOutcome::SendPtb(narrow_ptb4) = relay_tun_packet_to_connection(
            &mut narrow_conns,
            &mut dirty,
            &narrow_metrics,
            1280,
            narrow_policy,
            owner,
            TunPacket::Local(&narrow_v4),
            now,
        ) else {
            panic!("IPv4-only narrow tunnel must keep emitting ICMPv4 Frag Needed");
        };
        assert_eq!(&narrow_ptb4[12..16], &[10, 0, 0, 2]);
        assert_eq!(
            u16::from_be_bytes([narrow_ptb4[26], narrow_ptb4[27]]),
            narrow_inner as u16
        );

        // 3. During active DPLPMTUD probing on a capable host (`local_max_datagram_size = 1450`),
        //    temporary effective_mtu < 1280 stays alive and avoids bogus PTBs, then aborts once
        //    the bounded probe deadline expires.
        let probing_policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: crate::tunnel::ip_mtu::DEFAULT_PMTUD_MAX_PROBES,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let mut probing_conns = FxHashMap::default();
        let probing_reg = Metrics::new(true);
        let probing_metrics = probing_reg
            .register_listener(
                "127.0.0.1:8443".parse().unwrap(),
                "http3",
                "none",
                1,
                false,
                false,
            )
            .remove(0);
        let dir2 = crate::test_support::TempDir::new("h3-relay-probing");
        let (c2, k2, _) =
            crate::test_support::write_ec_identity(dir2.path(), "server", Some("localhost"), true);
        let sa: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let pa: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let mut sc = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        sc.load_cert_chain_from_pem_file(c2.to_str().unwrap())
            .unwrap();
        sc.load_priv_key_from_pem_file(k2.to_str().unwrap())
            .unwrap();
        sc.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        sc.enable_dgram(true, 16, 16);
        sc.discover_pmtu(true);
        sc.set_max_recv_udp_payload_size(1450);
        sc.set_max_send_udp_payload_size(1450);
        sc.set_initial_max_data(1_000_000);
        sc.set_initial_max_stream_data_bidi_local(1_000_000);
        sc.set_initial_max_stream_data_bidi_remote(1_000_000);
        sc.set_initial_max_stream_data_uni(1_000_000);
        sc.set_initial_max_streams_bidi(16);
        sc.set_initial_max_streams_uni(16);
        let mut cc = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        cc.verify_peer(false);
        cc.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        cc.enable_dgram(true, 16, 16);
        cc.set_max_recv_udp_payload_size(1450);
        cc.set_max_send_udp_payload_size(1450);
        cc.set_initial_max_data(1_000_000);
        cc.set_initial_max_stream_data_bidi_local(1_000_000);
        cc.set_initial_max_stream_data_bidi_remote(1_000_000);
        cc.set_initial_max_stream_data_uni(1_000_000);
        cc.set_initial_max_streams_bidi(16);
        cc.set_initial_max_streams_uni(16);
        let scid = [0x88; CONN_ID_LEN];
        let mut p_srv = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            sa,
            pa,
            &mut sc,
        )
        .unwrap();
        let mut p_cli = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[0x89; CONN_ID_LEN]),
            pa,
            sa,
            &mut cc,
        )
        .unwrap();
        let mut hbuf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, si)) = p_cli.send(&mut hbuf) {
                let _ = p_srv.recv(
                    &mut hbuf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            if p_cli.is_established() && p_srv.is_established() {
                break;
            }
            while let Ok((len, si)) = p_srv.send(&mut hbuf) {
                let _ = p_cli.recv(
                    &mut hbuf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            if p_cli.is_established() && p_srv.is_established() {
                break;
            }
        }
        assert!(p_srv.is_established() && p_srv.pmtu().is_none());
        let mut h3c = quiche::h3::Config::new().unwrap();
        h3c.enable_extended_connect(true);
        let mut h3_cli = quiche::h3::Connection::with_transport(&mut p_cli, &h3c).unwrap();
        let mut h3s = quiche::h3::Connection::with_transport(&mut p_srv, &h3c).unwrap();
        let _ = h3_cli.poll(&mut p_cli);
        while let Ok((len, si)) = p_cli.send(&mut hbuf) {
            let _ = p_srv.recv(
                &mut hbuf[..len],
                quiche::RecvInfo {
                    from: si.from,
                    to: si.to,
                },
            );
        }
        let _ = h3s.poll(&mut p_srv);
        let lim = SourceAdmissionLimiter::new(4);
        let mut p_conn = ClientConnection::new(
            p_srv,
            1,
            Arc::clone(&probing_metrics),
            lim.try_acquire(pa.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        p_conn.h3 = Some(h3s);
        let mut p_tun = IpTunnel::new_with_policy(
            0,
            crate::tunnel::ip_scope::ConnectIpScope::unscoped(),
            crate::server::TargetPolicy::new(&["0.0.0.0/0".into(), "::/0".into()], &[]).unwrap(),
        );
        p_tun.assigned_addrs = vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V6("fd00::2".parse().unwrap()),
        ];
        p_conn.streams.insert(0, p_tun);
        probing_conns.insert(1, p_conn);
        let probing_v6 = build_v6_udp(
            "2001:db8::9".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            1280,
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut probing_conns,
                &mut dirty,
                &probing_metrics,
                1500,
                probing_policy,
                owner,
                TunPacket::Local(&probing_v6),
                now,
            ),
            TunRelayOutcome::None
        );
        assert_eq!(
            probing_conns[&1]
                .streams
                .get::<IpTunnel>(&0)
                .unwrap()
                .ipv6_mtu_probe_started,
            Some(now)
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut probing_conns,
                &mut dirty,
                &probing_metrics,
                1500,
                probing_policy,
                owner,
                TunPacket::Local(&probing_v6),
                now + probing_policy.probe_timeout,
            ),
            TunRelayOutcome::AbortIpv6Mtu
        );
    }

    #[test]
    fn migrated_verified_path_caps_forwarding_mtu_to_verified_1280_and_emits_ptb() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        fn build_v4_udp(src: Ipv4Addr, dst: Ipv4Addr, total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt
        }

        fn build_v6_udp(src: Ipv6Addr, dst: Ipv6Addr, total_len: usize) -> Vec<u8> {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src.octets());
            pkt[24..40].copy_from_slice(&dst.octets());
            pkt
        }

        let dir = crate::test_support::TempDir::new("h3-relay-migrated-cap");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let sa: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer1: std::net::SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let peer2: std::net::SocketAddr = "192.0.2.10:40001".parse().unwrap();

        let mut sc = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        sc.load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        sc.load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        sc.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        sc.enable_dgram(true, 16, 16);
        sc.discover_pmtu(true);
        sc.set_pmtud_max_probes(2);
        sc.set_max_recv_udp_payload_size(1450);
        sc.set_max_send_udp_payload_size(1450);
        sc.set_active_connection_id_limit(4);
        sc.set_initial_max_data(1_000_000);
        sc.set_initial_max_stream_data_bidi_local(1_000_000);
        sc.set_initial_max_stream_data_bidi_remote(1_000_000);
        sc.set_initial_max_stream_data_uni(1_000_000);
        sc.set_initial_max_streams_bidi(16);
        sc.set_initial_max_streams_uni(16);

        let mut cc = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        cc.verify_peer(false);
        cc.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        cc.enable_dgram(true, 16, 16);
        cc.set_max_recv_udp_payload_size(1450);
        cc.set_max_send_udp_payload_size(1200);
        cc.set_active_connection_id_limit(4);
        cc.set_initial_max_data(1_000_000);
        cc.set_initial_max_stream_data_bidi_local(1_000_000);
        cc.set_initial_max_stream_data_bidi_remote(1_000_000);
        cc.set_initial_max_stream_data_uni(1_000_000);
        cc.set_initial_max_streams_bidi(16);
        cc.set_initial_max_streams_uni(16);

        let scid = [0x8b; CONN_ID_LEN];
        let mut srv = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            sa,
            peer1,
            &mut sc,
        )
        .unwrap();
        let mut cli = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[0x8c; CONN_ID_LEN]),
            peer1,
            sa,
            &mut cc,
        )
        .unwrap();

        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, si)) = cli.send(&mut buf) {
                let _ = srv.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            while let Ok((len, si)) = srv.send(&mut buf) {
                let _ = cli.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            if cli.is_established() && srv.is_established() {
                break;
            }
        }
        assert!(cli.is_established() && srv.is_established());

        let metrics_reg = Metrics::new(true);
        let shard_metrics = metrics_reg
            .register_listener(sa, "http3", "none", 1, false, false)
            .remove(0);
        let limiter = SourceAdmissionLimiter::new(8);
        let mut conn = ClientConnection::new(
            srv,
            1,
            Arc::clone(&shard_metrics),
            limiter.try_acquire(peer1.ip()).unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        let mut h3c = quiche::h3::Config::new().unwrap();
        h3c.enable_extended_connect(true);
        let mut h3_cli = quiche::h3::Connection::with_transport(&mut cli, &h3c).unwrap();
        let mut h3_srv = quiche::h3::Connection::with_transport(&mut conn.quic, &h3c).unwrap();
        let _ = h3_cli.poll(&mut cli);
        for _ in 0..2 {
            while let Ok((len, si)) = cli.send(&mut buf) {
                let _ = conn.quic.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            let _ = h3_srv.poll(&mut conn.quic);
            while let Ok((len, si)) = conn.quic.send(&mut buf) {
                let _ = cli.recv(
                    &mut buf[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            let _ = h3_cli.poll(&mut cli);
        }
        conn.h3 = Some(h3_srv);
        assert!(conn.native_datagrams());

        let new_scid = [0x8d; CONN_ID_LEN];
        conn.quic
            .new_scid(&quiche::ConnectionId::from_ref(&new_scid), 1, false)
            .unwrap();
        let new_cscid = [0x8e; CONN_ID_LEN];
        cli.new_scid(&quiche::ConnectionId::from_ref(&new_cscid), 2, false)
            .unwrap();

        let policy = super::shard_tunnels::Ipv6MtuPolicy {
            discover_pmtu: true,
            pmtud_max_probes: 2,
            local_max_datagram_size: 1450,
            probe_timeout: Duration::from_secs(crate::tunnel::ip_mtu::IPV6_PMTUD_PROBE_WAIT_SECS),
        };
        let pump_pair = |cli: &mut quiche::Connection, conn: &mut ClientConnection, cap: usize| {
            let mut pkt = [0u8; 2048];
            for _ in 0..4 {
                while let Ok((len, si)) = cli.send(&mut pkt) {
                    if len <= cap {
                        let _ = conn.quic.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: si.from,
                                to: si.to,
                            },
                        );
                    }
                }
                while let Some(pre) = conn.capture_migrated_probe_send_snapshot() {
                    let Ok((len, si)) = conn.quic.send(&mut pkt) else {
                        break;
                    };
                    conn.observe_migrated_probe_send(pre, len, Some(si), Instant::now());
                    if len <= cap {
                        let _ = cli.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: si.from,
                                to: si.to,
                            },
                        );
                    }
                }
                while let Ok((len, si)) = conn.quic.send(&mut pkt) {
                    if len <= cap {
                        let _ = cli.recv(
                            &mut pkt[..len],
                            quiche::RecvInfo {
                                from: si.from,
                                to: si.to,
                            },
                        );
                    }
                }
            }
        };
        pump_pair(&mut cli, &mut conn, 1450);

        // Migrate onto peer2 where PathStats::pmtu == 1450, quic.pmtu() == None, and real path
        // only carries ~1350-byte UDP datagrams (passes 1328-byte probe, drops 1421/1441-byte pkts).
        cli.migrate(peer2, sa).unwrap();
        let _ = cli.probe_path(peer2, sa);
        let _ = cli.send_ack_eliciting();
        pump_pair(&mut cli, &mut conn, 1450);
        let _ = Shard::handle_path_events(None, &shard_metrics, &mut conn, policy);
        assert_eq!(
            conn.quic
                .path_stats()
                .find(|p| p.active)
                .map(|p| p.peer_addr),
            Some(peer2)
        );
        assert_eq!(
            conn.quic.path_stats().find(|p| p.active).map(|p| p.pmtu),
            Some(1450)
        );
        assert!(conn.quic.pmtu().is_none());

        let now = Instant::now();
        conn.sync_migrated_path_probe();
        // Before verification, even an IPv4-only tunnel stays clamped to the 1200-byte baseline (1158 B for 16B CID).
        let unverified_v4 = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(&conn)
            .classify(false, 2, policy, false);
        assert_eq!(
            unverified_v4,
            (
                Some(1158),
                crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient
            )
        );

        let mut connections = FxHashMap::default();
        let mut tun = IpTunnel::new_with_policy(
            0,
            crate::tunnel::ip_scope::ConnectIpScope::unscoped(),
            crate::server::TargetPolicy::new(&["0.0.0.0/0".into(), "::/0".into()], &[]).unwrap(),
        );
        tun.assigned_addrs = vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V6("fd00::2".parse().unwrap()),
        ];
        conn.streams.insert(0, tun);
        connections.insert(1u64, conn);

        let owner = TunnelOwner {
            conn_id: 1,
            stream_id: 0,
        };
        let mut dirty = DirtySet::default();

        // While unverified, verify the migrated path using a 1328-byte probe (under 1350-byte cap).
        {
            let c = connections.get_mut(&1).unwrap();
            assert_eq!(
                c.ensure_migrated_path_probe(0, policy.pmtud_max_probes, now),
                crate::connection::migrated_probe::MigratedValidationState::Unverified
            );
            pump_pair(&mut cli, c, 1350);
            assert!(c.poll_migrated_path_probe(
                policy.pmtud_max_probes,
                policy.probe_timeout,
                now + Duration::from_millis(100),
            ));
            let snap = super::shard_tunnels::QuicIpv6MtuSnapshot::from_client(c);
            assert_eq!(
                snap.classify(true, 2, policy, false),
                (
                    Some(crate::tunnel::ip_mtu::IPV6_MIN_TUNNEL_MTU),
                    crate::tunnel::ip_mtu::Ipv6MtuStatus::ConfirmedSufficient
                )
            );
        }

        // Packets larger than verified 1280 B (1380 B IPv4 DF & 1400 B IPv6) must NOT be forwarded
        // even though PathStats::pmtu == 1450; they must return ICMP PTB with Next-Hop MTU = 1280.
        let v4_oversize = build_v4_udp(
            Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(10, 0, 0, 2),
            1380,
        );
        let TunRelayOutcome::SendPtb(ptb4) = relay_tun_packet_to_connection(
            &mut connections,
            &mut dirty,
            &shard_metrics,
            1500,
            policy,
            owner,
            TunPacket::Local(&v4_oversize),
            now,
        ) else {
            panic!(
                "1380-byte IPv4 DF packet on 1280-verified migrated path must emit ICMP Frag Needed"
            );
        };
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1280);

        let v6_oversize = build_v6_udp(
            "2001:db8::9".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            1400,
        );
        let TunRelayOutcome::SendPtb(ptb6) = relay_tun_packet_to_connection(
            &mut connections,
            &mut dirty,
            &shard_metrics,
            1500,
            policy,
            owner,
            TunPacket::Local(&v6_oversize),
            now,
        ) else {
            panic!("1400-byte IPv6 packet on 1280-verified migrated path must emit ICMPv6 PTB");
        };
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            1280
        );
        assert_eq!(connections[&1].quic.dgram_send_queue_len(), 0);

        // Packets <= verified 1280 B (both IPv4 & IPv6) are forwarded into the QUIC datagram queue.
        let v4_fit = build_v4_udp(
            Ipv4Addr::new(198, 51, 100, 9),
            Ipv4Addr::new(10, 0, 0, 2),
            1280,
        );
        let v6_fit = build_v6_udp(
            "2001:db8::9".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            1280,
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut connections,
                &mut dirty,
                &shard_metrics,
                1500,
                policy,
                owner,
                TunPacket::Local(&v4_fit),
                now,
            ),
            TunRelayOutcome::None
        );
        assert_eq!(
            relay_tun_packet_to_connection(
                &mut connections,
                &mut dirty,
                &shard_metrics,
                1500,
                policy,
                owner,
                TunPacket::Local(&v6_fit),
                now,
            ),
            TunRelayOutcome::None
        );
        assert_eq!(connections[&1].quic.dgram_send_queue_len(), 2);
    }
}
