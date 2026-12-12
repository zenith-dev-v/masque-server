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

fn stage_validated_ip_to_tun(
    shared: &Shared,
    metrics: &ShardMetrics,
    tunnel: &mut IpTunnel,
    payload: &[u8],
    stream_id: u64,
    now: Instant,
    tun_send: &mut TunSendBatch,
) {
    if !super::tun_dispatch::validate_client_ip_packet(
        payload,
        &tunnel.assigned_addrs,
        &shared.ip_policy,
        stream_id,
        "http3",
    ) {
        return;
    }
    tunnel.last_activity = now;
    if let Some(tun) = &shared.tun {
        if tun_send.is_full() {
            flush_tun_send_nonblocking(tun, tun_send, metrics);
        }
        tun_send.push(payload);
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

    /// Relay QUIC DATAGRAMs from clients to target UDP sockets and TUN device.
    ///
    /// A connection only has datagrams to hand over after receiving a packet,
    /// which is exactly what puts it in `dirty`.
    pub(super) fn relay_client_datagrams(&mut self, dirty: &[u64], tun_send: &mut TunSendBatch) {
        // Which tunnels have datagrams waiting to be written, so the flush at
        // the end of each connection does not have to scan all of them.
        let mut staged_udp_tunnels = std::mem::take(&mut self.stream_work);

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
                let Ok((0, context_len)) = masque_wire::varint::decode(&wire[header_len..]) else {
                    continue;
                };
                let payload_offset = header_len + context_len;

                // Active native UDP/IP datagrams reuse the resolved row index directly.
                if let Some(route) = native_route {
                    use crate::connection::NativeDatagramRoute;
                    match route {
                        NativeDatagramRoute::Udp(row_index) => {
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
                            let payload = &wire[payload_offset..];
                            let tunnel = client.streams.ip_at_mut(row_index);
                            stage_validated_ip_to_tun(
                                &self.shared,
                                &self.metrics,
                                tunnel,
                                payload,
                                stream_id,
                                now,
                                tun_send,
                            );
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

                    let payload = &wire[payload_offset..];

                    // Check IP tunnels — validate source and destination before TUN.
                    if let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&stream_id) {
                        stage_validated_ip_to_tun(
                            &self.shared,
                            &self.metrics,
                            tunnel,
                            payload,
                            stream_id,
                            now,
                            tun_send,
                        );
                        continue;
                    }
                }

                let payload = &wire[payload_offset..];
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
                let Ok((0, context_len)) = masque_wire::varint::decode(&wire[header_len..]) else {
                    continue;
                };
                let payload_offset = header_len + context_len;

                if let Some(route) = native_route {
                    use crate::connection::NativeDatagramRoute;
                    match route {
                        NativeDatagramRoute::Udp(row_index) => {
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
                            let payload = &wire[payload_offset..];
                            let tunnel = client.streams.ip_at_mut(row_index);
                            stage_validated_ip_to_tun(
                                &self.shared,
                                &self.metrics,
                                tunnel,
                                payload,
                                stream_id,
                                now,
                                tun_send,
                            );
                            continue;
                        }
                        NativeDatagramRoute::Pending => {}
                        NativeDatagramRoute::Drop | NativeDatagramRoute::AbortRequest => {
                            unreachable!()
                        }
                    }
                } else {
                    if let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id) {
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

                    let payload = &wire[payload_offset..];
                    if let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&stream_id) {
                        stage_validated_ip_to_tun(
                            &self.shared,
                            &self.metrics,
                            tunnel,
                            payload,
                            stream_id,
                            now,
                            tun_send,
                        );
                        continue;
                    }
                }

                let payload = &wire[payload_offset..];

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
            if let Some(client) = self.connections.get_mut(&batch.connection_index) {
                let native = client.native_datagrams();
                if let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&batch.stream_id) {
                    self.dirty.mark(batch.connection_index);
                    let datagrams = match batch.datagrams {
                        Ok(datagrams) => datagrams,
                        Err(error) => {
                            debug!(stream_id = batch.stream_id, %error, "target recv failed");
                            Self::reset_udp_stream(client, batch.stream_id);
                            continue;
                        }
                    };
                    tunnel.last_activity = now;

                    let datagram_count = datagrams.len();
                    delivered_datagrams = delivered_datagrams.saturating_add(datagram_count);
                    let mut oversize = 0;
                    for (index, datagram) in datagrams.into_packets().enumerate() {
                        if !native {
                            if let Ok(decoded) = datagram::decode_ref(&datagram)
                                && !client.queue_datagram_capsule(batch.stream_id, decoded.payload)
                            {
                                self.metrics.record_datagram_queue_drop(1);
                            }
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
                    self.relay_local_tun_packet(owner, TunPacket::Local(packet), now);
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
        mut batch: ForwardedTunBatch,
    ) -> Option<ForwardedTunBatch> {
        let now = Instant::now();
        let mut remaining = MAX_TUN_RECV_BATCH;
        loop {
            let count = remaining.min(batch.packets.len());
            for (owner, packet) in batch.packets.by_ref().take(count) {
                self.relay_local_tun_packet(owner, TunPacket::Forwarded(packet), now);
            }
            remaining -= count;
            if batch.packets.len() != 0 {
                return Some(batch);
            }
            if remaining == 0 {
                return None;
            }
            batch = self.tun_rx.try_recv().ok()?;
        }
    }

    fn relay_local_tun_packet(&mut self, owner: TunnelOwner, pkt: TunPacket<'_>, now: Instant) {
        let Some(client) = self.connections.get_mut(&owner.conn_id) else {
            return;
        };

        if !client.native_datagrams() {
            if let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&owner.stream_id) {
                tunnel.last_activity = now;
                self.dirty.mark(owner.conn_id);
                if !pkt
                    .payload(&tunnel.header)
                    .is_some_and(|payload| client.queue_datagram_capsule(owner.stream_id, payload))
                {
                    self.metrics.record_datagram_queue_drop(1);
                }
            }
            return;
        }

        // Update tunnel activity and send DATAGRAM to client.
        if let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&owner.stream_id) {
            // Local packets still need framing. Check capacity before allocating.
            if client.quic.is_dgram_send_queue_full() {
                self.metrics.record_datagram_queue_drop(1);
                return;
            }

            tunnel.last_activity = now;
            self.dirty.mark(owner.conn_id);

            match client.quic.dgram_send_buf(pkt.into_wire(&tunnel.header)) {
                Ok(()) => {}
                Err(quiche::Error::Done) => self.metrics.record_datagram_queue_drop(1),
                // Oversized, or datagrams disabled — dropping this packet says
                // nothing about the next one, so keep draining the device.
                Err(e) => {
                    debug!(
                        stream_id = owner.stream_id,
                        %e,
                        "dgram_send for TUN packet failed"
                    );
                }
            }
        }
    }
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
}
