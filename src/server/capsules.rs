//! Bounded HTTP/3 capsule I/O for CONNECT-UDP and CONNECT-IP.

use crate::tunnel::ip::IpTunnel;
use crate::tunnel::udp::PendingUdpTunnel;
use crate::tunnel::udp::UdpTunnel;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::{Shard, Shared};
use crate::capsule::datagram::DatagramCapsules;
use crate::capsule::decoder::DecodeError;
use crate::capsule::ip::{AddressRequests, IpCapsules};
use crate::capsule::udp_bind::{UdpBindCapsuleEvent, UdpBindCapsules};
use crate::capsule::{self, CapsuleFrame};
use crate::connection::{AwaitingAuth, ClientConnection};
use crate::tunnel::udp::EarlyUdpDatagrams;
use crate::tunnel::udp_bind::assign_input_from_wire;
use crate::tunnel::udp_bind::state::{
    AssignOutcome, CloseOutcome, should_purge_native_datagram, should_purge_queued_capsule,
};
use crate::{varint, wire_udp_bind};

const MAX_STREAM_SEND_BYTES: usize = 256 * 1024;
const MAX_CONNECTION_SEND_BYTES: usize = 1024 * 1024;
const MAX_STREAM_SEND_PACKETS: usize = 64;
const MAX_CONNECTION_SEND_PACKETS: usize = 256;
const MAX_RECEIVED_PACKETS: usize = 64;
const MAX_RECEIVED_BYTES: usize = 256 * 1024;
pub(super) const MAX_UDP_PAYLOAD: usize = 65_527;
const MAX_IP_CAPSULE_DECODE_PAYLOAD: usize = 64 * 1024;

enum StreamDecoder {
    Datagram(DatagramCapsules),
    Ip(IpCapsules),
    UdpBind(UdpBindCapsules),
}

impl StreamDecoder {
    fn decode_with(
        &mut self,
        data: &[u8],
        mut on_datagram: impl FnMut(&[u8]) -> Result<(), DecodeError>,
        on_control: impl FnMut(CapsuleFrame) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        match self {
            Self::Datagram(decoder) => {
                decoder.decode_slices_with(data, |_, value| on_datagram(value))
            }
            Self::Ip(decoder) => decoder.decode_with(data, on_datagram, on_control),
            Self::UdpBind(decoder) => decoder.decode_with(data, on_datagram, on_control),
        }
    }

    fn is_partial(&self) -> bool {
        match self {
            Self::Datagram(decoder) => decoder.is_partial(),
            Self::Ip(decoder) => decoder.is_partial(),
            Self::UdpBind(decoder) => decoder.is_partial(),
        }
    }
}

struct QueuedCapsule {
    bytes: Vec<u8>,
    bound_context_id: Option<u64>,
}

pub(crate) struct CapsuleStream {
    decoder: StreamDecoder,
    address_requests: Option<AddressRequests>,
    send: VecDeque<QueuedCapsule>,
    offset: usize,
    bytes: usize,
    pub(super) max_payload: usize,
    max_decode_payload: usize,
    finished_at: Option<Instant>,
    // Keep the original shared budget charged until the first body read can
    // distinguish an open request from an unread body followed by FIN.
    early_udp_datagrams: Option<EarlyUdpDatagrams>,
}

impl CapsuleStream {
    pub(super) fn new_udp(max_payload: usize, early_datagrams: EarlyUdpDatagrams) -> Self {
        Self {
            early_udp_datagrams: Some(early_datagrams),
            ..Self::new(max_payload)
        }
    }

    pub(super) fn new_udp_bind(max_payload: usize, early_datagrams: EarlyUdpDatagrams) -> Self {
        Self {
            decoder: StreamDecoder::UdpBind(UdpBindCapsules::new(
                max_payload + wire_udp_bind::MAX_BOUND_UDP_CONTEXT_HEADER_LEN,
            )),
            early_udp_datagrams: Some(early_datagrams),
            ..Self::new(max_payload)
        }
    }

    pub(super) fn new_ip(max_payload: usize) -> Self {
        let max_decode_payload = MAX_IP_CAPSULE_DECODE_PAYLOAD.max(max_payload);
        Self {
            decoder: StreamDecoder::Ip(IpCapsules::new(max_decode_payload + 8)),
            address_requests: Some(AddressRequests::default()),
            max_decode_payload,
            ..Self::new(max_payload)
        }
    }

    /// None denotes an open request, whose ordinary activity timeout applies.
    pub(super) fn drain_expired(&self, now: Instant, timeout: Duration) -> Option<bool> {
        self.finished_at
            .map(|finished| now.saturating_duration_since(finished) > timeout)
    }

    pub(super) fn has_partial_output(&self) -> bool {
        self.offset != 0
    }
    pub(super) fn new(max_payload: usize) -> Self {
        Self {
            decoder: StreamDecoder::Datagram(DatagramCapsules::new(max_payload + 8)),
            address_requests: None,
            send: VecDeque::new(),
            offset: 0,
            bytes: 0,
            max_payload,
            max_decode_payload: max_payload,
            finished_at: None,
            early_udp_datagrams: None,
        }
    }
}

impl ClientConnection {
    pub(super) fn native_datagrams(&self) -> bool {
        self.h3
            .as_ref()
            .is_some_and(|h3| h3.dgram_enabled_by_peer(&self.quic))
    }

    pub(super) fn queue_capsule_bytes(&mut self, stream_id: u64, data: Vec<u8>) -> bool {
        self.queue_capsule_entry(stream_id, data, None)
    }

    fn queue_capsule_entry(
        &mut self,
        stream_id: u64,
        data: Vec<u8>,
        bound_context_id: Option<u64>,
    ) -> bool {
        let Some(stream) = self.capsule_streams.get_mut(&stream_id) else {
            return false;
        };
        // FIN drains only output already staged for this request. Later TUN
        // packets must not keep growing the queue while a control reply drains.
        if stream.finished_at.is_some()
            || stream.bytes + data.len() > MAX_STREAM_SEND_BYTES
            || self.capsule_send_bytes + data.len() > MAX_CONNECTION_SEND_BYTES
            || stream.send.len() >= MAX_STREAM_SEND_PACKETS
            || self.capsule_send_packets >= MAX_CONNECTION_SEND_PACKETS
        {
            return false;
        }
        stream.bytes += data.len();
        self.capsule_send_bytes += data.len();
        self.capsule_send_packets += 1;
        stream.send.push_back(QueuedCapsule {
            bytes: data,
            bound_context_id,
        });
        self.capsule_writable.insert(stream_id);
        true
    }

    pub(super) fn queue_datagram_capsule(&mut self, stream_id: u64, payload: &[u8]) -> bool {
        // Check bounds before allocating the framing buffer.
        let Some(stream) = self.capsule_streams.get(&stream_id) else {
            return false;
        };
        if stream.finished_at.is_some()
            || self.capsule_send_bytes.saturating_add(payload.len() + 17)
                > MAX_CONNECTION_SEND_BYTES
            || stream.bytes.saturating_add(payload.len() + 17) > MAX_STREAM_SEND_BYTES
            || stream.send.len() >= MAX_STREAM_SEND_PACKETS
            || self.capsule_send_packets >= MAX_CONNECTION_SEND_PACKETS
        {
            return false;
        }
        let mut capsule = Vec::with_capacity(payload.len() + 17);
        capsule::encoder::encode_datagram_context_zero(payload, &mut capsule);
        self.queue_capsule_bytes(stream_id, capsule)
    }

    pub(super) fn queue_bound_datagram_capsule(
        &mut self,
        stream_id: u64,
        context_id: u64,
        uncompressed_peer: Option<std::net::SocketAddr>,
        payload: &[u8],
    ) -> bool {
        let Some(stream) = self.capsule_streams.get(&stream_id) else {
            return false;
        };
        let Some(value_len) = wire_udp_bind::encoded_bound_datagram_payload_len(
            context_id,
            uncompressed_peer,
            payload.len(),
        ) else {
            return false;
        };
        let Ok(len_varint) = varint::encoded_len(value_len as u64) else {
            return false;
        };
        let capsule_len = 1 + len_varint + value_len;
        // Reserve 8 packet slots per stream (16 per connection) for control replies.
        const CONTROL_HEADROOM_STREAM: usize = 8;
        const CONTROL_HEADROOM_CONN: usize = 16;
        if stream.finished_at.is_some()
            || self.capsule_send_bytes.saturating_add(capsule_len) > MAX_CONNECTION_SEND_BYTES
            || stream.bytes.saturating_add(capsule_len) > MAX_STREAM_SEND_BYTES
            || stream.send.len() >= MAX_STREAM_SEND_PACKETS.saturating_sub(CONTROL_HEADROOM_STREAM)
            || self.capsule_send_packets
                >= MAX_CONNECTION_SEND_PACKETS.saturating_sub(CONTROL_HEADROOM_CONN)
        {
            return false;
        }
        let mut capsule = Vec::with_capacity(capsule_len);
        let _ = varint::encode_to_buf(capsule::CAPSULE_DATAGRAM, &mut capsule);
        let _ = varint::encode_to_buf(value_len as u64, &mut capsule);
        if wire_udp_bind::encode_bound_datagram_payload(
            context_id,
            uncompressed_peer,
            payload,
            &mut capsule,
        )
        .is_err()
        {
            return false;
        }
        self.queue_capsule_entry(stream_id, capsule, Some(context_id))
    }

    pub(super) fn purge_bound_udp_context_output(&mut self, stream_id: u64, context_id: u64) {
        self.quic.dgram_purge_outgoing(|wire| {
            crate::datagram::decode_ref(wire).is_ok_and(|dgram| {
                should_purge_native_datagram(
                    dgram.stream_id,
                    dgram.context_id,
                    stream_id,
                    context_id,
                )
            })
        });
        let Some(stream) = self.capsule_streams.get_mut(&stream_id) else {
            return;
        };
        let front_offset = stream.offset;
        let mut removed_bytes = 0usize;
        let mut removed_packets = 0usize;
        let mut index = 0usize;
        stream.send.retain(|entry| {
            let purge = should_purge_queued_capsule(
                index,
                front_offset,
                entry.bound_context_id,
                context_id,
            );
            index += 1;
            if purge {
                removed_bytes += entry.bytes.len();
                removed_packets += 1;
            }
            !purge
        });
        stream.bytes -= removed_bytes;
        self.capsule_send_bytes -= removed_bytes;
        self.capsule_send_packets -= removed_packets;
        if stream.send.is_empty() {
            stream.offset = 0;
            self.capsule_writable.remove(&stream_id);
        }
    }

    pub(super) fn mark_capsule_finished(&mut self, stream_id: u64) {
        if let Some(stream) = self.capsule_streams.get_mut(&stream_id)
            && stream.finished_at.is_none()
        {
            stream.finished_at = Some(Instant::now());
            self.finished_capsules.push(stream_id);
        }
    }

    fn discard_capsule_output(&mut self, stream_id: u64) {
        if let Some(stream) = self.capsule_streams.get_mut(&stream_id) {
            self.capsule_send_bytes -= stream.bytes;
            self.capsule_send_packets -= stream.send.len();
            stream.send.clear();
            stream.bytes = 0;
            stream.offset = 0;
        }
        self.capsule_writable.remove(&stream_id);
    }

    pub(super) fn remove_capsule_stream(&mut self, stream_id: u64) {
        if let Some(stream) = self.capsule_streams.remove(&stream_id) {
            self.capsule_send_bytes -= stream.bytes;
            self.capsule_send_packets -= stream.send.len();
            // Native DATAGRAMs already queued in quiche can outlive their
            // response stream unless discarded with the capsule state.
            self.quic.dgram_purge_outgoing(|wire| {
                crate::varint::decode(wire).is_ok_and(|(id, _)| id == stream_id / 4)
            });
        }
        self.capsule_readable.remove(&stream_id);
        self.capsule_read_resumes.remove(&stream_id);
        self.capsule_writable.remove(&stream_id);
        self.finished_capsules.retain(|id| *id != stream_id);
    }

    pub(super) fn flush_capsule_output(&mut self) {
        if self.capsule_writable.is_empty() {
            return;
        }
        let Some(h3) = self.h3.as_mut() else {
            return;
        };
        self.capsule_writable.retain(|stream_id| {
            let Some(stream) = self.capsule_streams.get_mut(stream_id) else {
                return false;
            };
            while let Some(entry) = stream.send.front() {
                match h3.send_body(
                    &mut self.quic,
                    *stream_id,
                    &entry.bytes[stream.offset..],
                    false,
                ) {
                    Ok(0) | Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                        return true;
                    }
                    Ok(written) => {
                        let data_len = entry.bytes.len();
                        stream.offset += written;
                        if stream.offset == data_len {
                            // Charge the complete allocation until it is
                            // released, including a partially sent prefix.
                            stream.bytes -= data_len;
                            self.capsule_send_bytes -= data_len;
                            self.capsule_send_packets -= 1;
                            stream.send.pop_front();
                            stream.offset = 0;
                        }
                    }
                    Err(_) => {
                        self.capsule_send_bytes -= stream.bytes;
                        self.capsule_send_packets -= stream.send.len();
                        stream.bytes = 0;
                        stream.send.clear();
                        stream.offset = 0;
                        return false;
                    }
                }
            }
            false
        });
    }
}

impl Shard {
    pub(super) fn read_capsule_bodies(&mut self, dirty: &[u64]) {
        const MAX_FRAMING_RETRIES: usize = 32;
        for index in dirty {
            let Some(client) = self.connections.get(index) else {
                continue;
            };
            if client.capsule_readable.is_empty() && client.capsule_read_resumes.is_empty() {
                continue;
            }
            let mut framing_before = crate::fxhash::FxHashMap::default();
            for attempt in 0..MAX_FRAMING_RETRIES {
                self.read_capsule_bodies_once(*index);
                let Some(client) = self.connections.get_mut(index) else {
                    break;
                };
                if client.quic.local_error().is_some()
                    || client.quic.is_draining()
                    || client.quic.is_closed()
                {
                    client.capsule_read_resumes.clear();
                    break;
                }
                if client.capsule_read_resumes.is_empty() {
                    break;
                }
                for stream in &client.capsule_read_resumes {
                    framing_before
                        .entry(*stream)
                        .or_insert_with(|| client.quic.stream_readable_len(*stream, usize::MAX));
                }
                // recv_body can stop at an empty DATA frame. Polling advances
                // its frame state before another read, even without a packet.
                self.poll_http3_events(*index);
                if attempt + 1 == MAX_FRAMING_RETRIES
                    && let Some(client) = self.connections.get_mut(index)
                {
                    // Continue on a local wake only when this bounded batch
                    // consumed bytes. A partial frame/gap cannot busy-loop.
                    client.capsule_read_resumes.retain(|stream| {
                        framing_before.get(stream).is_some_and(|before| {
                            client.quic.stream_readable_len(*stream, usize::MAX) < *before
                        })
                    });
                }
            }
        }
    }

    fn read_capsule_bodies_once(&mut self, index: u64) {
        let Some(client) = self.connections.get_mut(&index) else {
            return;
        };
        self.stream_work.extend(client.capsule_readable.drain());
        for stream_id in self.stream_work.drain(..) {
            client.capsule_read_resumes.remove(&stream_id);
            if client.streams.get::<AwaitingAuth>(&stream_id).is_some()
                || client.streams.get::<PendingUdpTunnel>(&stream_id).is_some()
            {
                client.capsule_readable.insert(stream_id);
                continue;
            }
            if !client.capsule_streams.contains_key(&stream_id) {
                continue;
            }
            if client.h3.is_none() {
                continue;
            }
            let mut input = [0; 16 * 1024];
            let mut failed = false;
            let mut qsid = [0_u8; 8];
            let qsid_len =
                varint::encode(stream_id / 4, &mut qsid).expect("request QSID fits varint");
            loop {
                let count = match client.h3.as_mut().unwrap().recv_body(
                    &mut client.quic,
                    stream_id,
                    &mut input,
                ) {
                    Ok(0) | Err(quiche::h3::Error::Done) => break,
                    Ok(count) => count,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                };
                let mut control_frames = Vec::new();
                let mut bind_events: Vec<UdpBindCapsuleEvent> = Vec::new();
                let is_udp_bind = {
                    let stream = client.capsule_streams.get_mut(&stream_id).unwrap();
                    let max_decode_payload = stream.max_decode_payload;
                    let is_udp_bind = matches!(stream.decoder, StreamDecoder::UdpBind(_));
                    let received_capsules = &mut client.received_capsules;
                    let received_capsule_bytes = &mut client.received_capsule_bytes;
                    let metrics = &self.metrics;
                    let decode_res = if let StreamDecoder::UdpBind(decoder) = &mut stream.decoder {
                        match decoder.decode(&input[..count]) {
                            Ok(events) => {
                                bind_events = events;
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    } else {
                        stream.decoder.decode_with(
                            &input[..count],
                            |payload| {
                                let Ok((context, context_len)) = varint::decode(payload) else {
                                    return Ok(());
                                };
                                if context != 0 {
                                    return Ok(());
                                }
                                if payload.len() - context_len > max_decode_payload {
                                    return Err(DecodeError::TooLarge {
                                        length: (payload.len() - context_len) as u64,
                                        max: max_decode_payload,
                                    });
                                }
                                if received_capsules.len() >= MAX_RECEIVED_PACKETS
                                    || *received_capsule_bytes + payload.len() + 8
                                        > MAX_RECEIVED_BYTES
                                {
                                    metrics.record_datagram_queue_drop(1);
                                    return Ok(());
                                }
                                let mut wire =
                                    bytes::BytesMut::with_capacity(qsid_len + payload.len());
                                wire.extend_from_slice(&qsid[..qsid_len]);
                                wire.extend_from_slice(payload);
                                let wire = wire.freeze();
                                *received_capsule_bytes += wire.len();
                                received_capsules.push_back(wire);
                                Ok(())
                            },
                            |frame| {
                                control_frames.push(frame);
                                Ok(())
                            },
                        )
                    };
                    if decode_res.is_err() {
                        failed = true;
                        break;
                    }
                    is_udp_bind
                };
                if is_udp_bind {
                    let now = Instant::now();
                    let mut reply_batch: Vec<u8> = Vec::new();
                    for event in bind_events {
                        match event {
                            UdpBindCapsuleEvent::Datagram(raw) => {
                                let Ok((context_id, context_len)) = varint::decode(&raw) else {
                                    failed = true;
                                    break;
                                };
                                let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id)
                                else {
                                    failed = true;
                                    break;
                                };
                                if !Self::relay_bound_udp_egress(
                                    tunnel,
                                    context_id,
                                    &raw[context_len..],
                                    now,
                                    &self.metrics,
                                ) {
                                    failed = true;
                                    break;
                                }
                            }
                            UdpBindCapsuleEvent::Control(frame) => {
                                let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id)
                                else {
                                    failed = true;
                                    break;
                                };
                                let Some(bound) = tunnel.bound.as_deref_mut() else {
                                    failed = true;
                                    break;
                                };
                                match frame {
                                    CapsuleFrame::CompressionAssign(assign) => {
                                        let has_v4 = bound.supports_family(true);
                                        let has_v6 = bound.supports_family(false);
                                        let crate::tunnel::udp_bind::BoundUdpTunnelState {
                                            policy,
                                            contexts,
                                            ..
                                        } = bound;
                                        let outcome = contexts.on_compression_assign(
                                            assign_input_from_wire(assign),
                                            |peer| policy.is_allowed_socket(peer),
                                            |is_v4| if is_v4 { has_v4 } else { has_v6 },
                                        );
                                        match outcome {
                                            AssignOutcome::Ack(id) => {
                                                tunnel.last_activity = now;
                                                capsule::encoder::encode_compression_ack(
                                                    id,
                                                    &mut reply_batch,
                                                );
                                            }
                                            AssignOutcome::ClosePolicy(id) => {
                                                tunnel.last_activity = now;
                                                self.metrics.record_udp_bind_policy_drop(1);
                                                capsule::encoder::encode_compression_close(
                                                    id,
                                                    &mut reply_batch,
                                                );
                                            }
                                            AssignOutcome::CloseCapacityOrFamily(id) => {
                                                tunnel.last_activity = now;
                                                capsule::encoder::encode_compression_close(
                                                    id,
                                                    &mut reply_batch,
                                                );
                                            }
                                            AssignOutcome::AbortStream => {
                                                failed = true;
                                            }
                                        }
                                        if !failed && reply_batch.len() >= 4096 {
                                            let batch = std::mem::take(&mut reply_batch);
                                            if !client.queue_capsule_bytes(stream_id, batch) {
                                                failed = true;
                                                break;
                                            }
                                        }
                                    }
                                    CapsuleFrame::CompressionAck(id) => {
                                        let _ = bound.contexts.on_compression_ack(id);
                                        failed = true;
                                        break;
                                    }
                                    CapsuleFrame::CompressionClose(id) => {
                                        match bound.contexts.on_compression_close(id) {
                                            CloseOutcome::AbortStream => {
                                                failed = true;
                                                break;
                                            }
                                            CloseOutcome::Closed | CloseOutcome::AlreadyClosed => {
                                                tunnel.last_activity = now;
                                                client
                                                    .purge_bound_udp_context_output(stream_id, id);
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                                if failed {
                                    break;
                                }
                            }
                        }
                    }
                    if !failed
                        && !reply_batch.is_empty()
                        && !client.queue_capsule_bytes(stream_id, reply_batch)
                    {
                        failed = true;
                    }
                    if failed {
                        break;
                    }
                    continue;
                }
                for frame in control_frames {
                    let CapsuleFrame::AddressRequest(requests) = frame else {
                        continue;
                    };
                    let Some(tunnel) = client.streams.get_mut::<IpTunnel>(&stream_id) else {
                        failed = true;
                        break;
                    };
                    let reply = client
                        .capsule_streams
                        .get_mut(&stream_id)
                        .unwrap()
                        .address_requests
                        .as_mut()
                        .unwrap()
                        .respond(&requests, &tunnel.assigned_addrs);
                    let Ok(reply) = reply else {
                        failed = true;
                        break;
                    };
                    tunnel.last_activity = std::time::Instant::now();
                    let mut output = Vec::new();
                    capsule::encoder::encode(&reply, &mut output);
                    if !client.queue_capsule_bytes(stream_id, output) {
                        failed = true;
                        break;
                    }
                }
                if failed {
                    break;
                }
            }
            if client.quic.stream_finished(stream_id) {
                failed |= client
                    .capsule_streams
                    .get(&stream_id)
                    .unwrap()
                    .decoder
                    .is_partial();
                client.mark_capsule_finished(stream_id);
            }
            if failed {
                Self::close_capsule_stream(&self.shared, client, stream_id, true);
            } else if client.quic.stream_readable(stream_id)
                && !client.quic.stream_finished(stream_id)
                && client.quic.local_error().is_none()
            {
                client.capsule_readable.insert(stream_id);
                client.capsule_read_resumes.insert(stream_id);
            } else {
                // stream_finished() only reports EOF after reading the
                // body. Do not replay native input retained during auth,
                // setup, or blocked response HEADERS before this point.
                // With EOF, discard the ambiguous native queue, but keep
                // the complete pre-FIN capsules staged above for relay.
                let early_datagrams = client
                    .capsule_streams
                    .get_mut(&stream_id)
                    .and_then(|stream| stream.early_udp_datagrams.take());
                if !client.quic.stream_finished(stream_id)
                    && client.quic.local_error().is_none()
                    && !client.quic.is_draining()
                    && !client.quic.is_closed()
                    && let Some(early_datagrams) = early_datagrams
                    && let Some(tunnel) = client.streams.get_mut::<UdpTunnel>(&stream_id)
                {
                    if tunnel.is_bound() {
                        Self::relay_early_bound_udp_datagrams(
                            tunnel,
                            early_datagrams,
                            &self.metrics,
                        );
                    } else {
                        Self::relay_early_udp_datagrams(tunnel, early_datagrams, &self.metrics);
                    }
                }
            }
        }
    }

    pub(super) fn finish_capsule_bodies(&mut self, dirty: &[u64]) {
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.finished_capsules.is_empty() {
                continue;
            }
            self.stream_work.append(&mut client.finished_capsules);
            for stream_id in self.stream_work.drain(..) {
                // All FIN paths drain complete CONNECT-IP control replies.
                // Reject truncated input before waiting for output credit;
                // the idle sweep bounds the drain from the first FIN.
                if client
                    .capsule_streams
                    .get(&stream_id)
                    .is_some_and(|stream| {
                        matches!(
                            stream.decoder,
                            StreamDecoder::Ip(_) | StreamDecoder::UdpBind(_)
                        ) && !stream.decoder.is_partial()
                            && !stream.send.is_empty()
                    })
                {
                    client.finished_capsules.push(stream_id);
                    continue;
                }
                Self::close_capsule_stream(&self.shared, client, stream_id, false);
            }
        }
    }

    pub(super) fn close_capsule_stream(
        shared: &Shared,
        client: &mut ClientConnection,
        stream_id: u64,
        reset: bool,
    ) {
        // FIN may arrive in its own event after the last body read. Validate
        // input here as well so every close path rejects a truncated capsule,
        // regardless of packet timing or whether this is UDP or CONNECT-IP.
        let reset = reset
            || client
                .capsule_streams
                .get(&stream_id)
                .is_some_and(|stream| stream.decoder.is_partial());
        let partial = client
            .capsule_streams
            .get(&stream_id)
            .is_some_and(CapsuleStream::has_partial_output);
        if reset || partial {
            let error = if reset {
                quiche::h3::WireErrorCode::MessageError as u64
            } else {
                quiche::h3::WireErrorCode::RequestCancelled as u64
            };
            let _ = client
                .quic
                .stream_shutdown(stream_id, quiche::Shutdown::Read, error);
            let _ = client
                .quic
                .stream_shutdown(stream_id, quiche::Shutdown::Write, error);
        } else {
            // UDP is lossy: discard whole unsent capsules on FIN, but never
            // send them after a retried FIN. IP control output has already
            // drained before reaching this path.
            if !client.streams.get::<IpTunnel>(&stream_id).is_some()
                && !client
                    .streams
                    .get::<UdpTunnel>(&stream_id)
                    .is_some_and(UdpTunnel::is_bound)
            {
                client.discard_capsule_output(stream_id);
            }
            if let Some(h3) = &mut client.h3
                && matches!(
                    h3.send_body(&mut client.quic, stream_id, &[], true),
                    Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked)
                )
            {
                // Even an empty H3 DATA frame needs flow-control credit for
                // its header. Retain the original deadline and retry FIN when
                // credit returns instead of silently abandoning the response.
                if !client.finished_capsules.contains(&stream_id) {
                    client.finished_capsules.push(stream_id);
                }
                return;
            }
        }
        client.streams.remove::<UdpTunnel>(&stream_id);
        client.streams.remove::<PendingUdpTunnel>(&stream_id);
        Self::teardown_ip_tunnel(shared, client, stream_id, client.index);
        client.remove_capsule_stream(stream_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::SourceAdmissionLimiter;
    use crate::connection::CONN_ID_LEN;
    use crate::metrics::Metrics;
    use crate::tunnel::resolver::ResolverBudget;

    pub(super) fn client() -> ClientConnection {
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
        ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            id,
            ResolverBudget::default().connection(),
        )
    }

    #[test]
    fn deferred_early_native_input_keeps_its_budget_and_clears_resume_state() {
        let mut client = client();
        let budget = crate::tunnel::udp::EarlyUdpBudget::default();
        let mut early = EarlyUdpDatagrams::new(budget.clone());
        assert!(early.push(&vec![0; 64 * 1024]));
        client
            .capsule_streams
            .insert(0, CapsuleStream::new_udp(MAX_UDP_PAYLOAD, early));
        client.capsule_readable.insert(0);
        client.capsule_read_resumes.insert(0);
        let mut other = EarlyUdpDatagrams::new(budget);
        assert!(!other.push(b"budget remains charged after setup"));
        client.remove_capsule_stream(0);
        assert!(other.push(&vec![0; 64 * 1024]));
        assert!(client.capsule_read_resumes.is_empty());
        assert!(client.capsule_readable.is_empty());
    }

    #[test]
    fn capsule_send_bytes_are_bounded_and_returned_when_a_stream_closes() {
        let mut client = client();
        for id in [0, 4, 8, 12] {
            client
                .capsule_streams
                .insert(id, CapsuleStream::new(MAX_UDP_PAYLOAD));
            for _ in 0..32 {
                assert!(client.queue_capsule_bytes(id, vec![0; 8192]));
            }
            assert!(!client.queue_capsule_bytes(id, vec![0]));
        }
        assert_eq!(client.capsule_send_bytes, MAX_CONNECTION_SEND_BYTES);
        client
            .capsule_streams
            .insert(16, CapsuleStream::new(MAX_UDP_PAYLOAD));
        assert!(!client.queue_capsule_bytes(16, vec![0]));
        client.remove_capsule_stream(0);
        assert_eq!(
            client.capsule_send_bytes,
            MAX_CONNECTION_SEND_BYTES - MAX_STREAM_SEND_BYTES
        );
        assert!(client.queue_capsule_bytes(16, vec![0]));
        for id in [4, 8, 12, 16] {
            client.remove_capsule_stream(id);
        }
        assert_eq!(client.capsule_send_bytes, 0);
        assert_eq!(client.capsule_send_packets, 0);
        assert!(client.capsule_writable.is_empty());
    }

    #[test]
    fn capsule_fin_keeps_one_fixed_deadline_and_stops_new_output() {
        let mut client = client();
        client
            .capsule_streams
            .insert(0, CapsuleStream::new_ip(1280));
        assert!(client.queue_capsule_bytes(0, vec![1; 64]));
        client.mark_capsule_finished(0);
        assert_eq!(client.finished_capsules, [0]);
        assert_eq!(
            client.capsule_streams[&0].drain_expired(Instant::now(), Duration::from_secs(1)),
            Some(false)
        );
        assert!(!client.queue_capsule_bytes(0, vec![2; 64]));
        assert!(!client.queue_datagram_capsule(0, &[3; 64]));
        assert_eq!(client.capsule_send_bytes, 64);
        assert_eq!(client.capsule_send_packets, 1);

        let expired = Instant::now() - Duration::from_secs(2);
        client.capsule_streams.get_mut(&0).unwrap().finished_at = Some(expired);
        let at_limit = expired + Duration::from_secs(1);
        assert_eq!(
            client.capsule_streams[&0].drain_expired(at_limit, Duration::from_secs(1)),
            Some(false)
        );
        assert_eq!(
            client.capsule_streams[&0]
                .drain_expired(at_limit + Duration::from_nanos(1), Duration::from_secs(1)),
            Some(true)
        );
        client.mark_capsule_finished(0);
        client.mark_capsule_finished(4); // Unknown streams allocate no state.
        assert_eq!(client.finished_capsules, [0]);
        assert_eq!(client.capsule_streams[&0].finished_at, Some(expired));
        assert_eq!(
            client.capsule_streams[&0].drain_expired(Instant::now(), Duration::from_secs(1)),
            Some(true)
        );
        client.discard_capsule_output(0);
        assert_eq!(client.capsule_send_bytes, 0);
        assert_eq!(client.capsule_send_packets, 0);
        assert!(client.capsule_streams[&0].send.is_empty());
        assert_eq!(client.capsule_streams[&0].finished_at, Some(expired));
        assert_eq!(client.finished_capsules, [0]);
        client.remove_capsule_stream(0);
        assert!(client.finished_capsules.is_empty());
        assert!(client.capsule_writable.is_empty());
        assert_eq!(client.capsule_send_bytes, 0);
        assert_eq!(client.capsule_send_packets, 0);
    }

    #[test]
    fn empty_datagrams_cannot_bypass_capsule_queue_packet_limits() {
        let mut client = client();
        for id in [0, 4, 8, 12] {
            client
                .capsule_streams
                .insert(id, CapsuleStream::new(MAX_UDP_PAYLOAD));
            for _ in 0..MAX_STREAM_SEND_PACKETS {
                assert!(client.queue_datagram_capsule(id, &[]));
            }
            assert!(!client.queue_datagram_capsule(id, &[]));
        }
        client
            .capsule_streams
            .insert(16, CapsuleStream::new(MAX_UDP_PAYLOAD));
        assert!(!client.queue_datagram_capsule(16, &[]));
        client.remove_capsule_stream(0);
        assert!(client.queue_datagram_capsule(16, &[]));
    }

    #[test]
    fn ip_capsule_stream_separates_forwarding_mtu_from_decode_safety_cap() {
        let mut stream = CapsuleStream::new_ip(1280);
        assert_eq!(stream.max_payload, 1280);
        assert_eq!(stream.max_decode_payload, MAX_IP_CAPSULE_DECODE_PAYLOAD);

        let mut encoded = Vec::new();
        let mut oversize_for_mtu = vec![0u8; 1351];
        oversize_for_mtu[0] = 0; // Context ID 0
        crate::capsule::encoder::encode(&CapsuleFrame::Datagram(oversize_for_mtu), &mut encoded);

        let mut payloads = Vec::new();
        stream
            .decoder
            .decode_with(
                &encoded,
                |payload| {
                    payloads.push(payload.len());
                    Ok(())
                },
                |_| Ok(()),
            )
            .expect("1350-byte IP payload must decode cleanly at 1280 tun_mtu");
        assert_eq!(payloads, [1351]);

        let mut too_large = Vec::new();
        let mut over_cap = vec![0u8; MAX_IP_CAPSULE_DECODE_PAYLOAD + 10];
        over_cap[0] = 0;
        crate::capsule::encoder::encode(&CapsuleFrame::Datagram(over_cap), &mut too_large);
        assert!(matches!(
            stream
                .decoder
                .decode_with(&too_large, |_| Ok(()), |_| Ok(())),
            Err(DecodeError::TooLarge { .. })
        ));
    }

    fn established_dgram_client() -> (
        quiche::test_utils::Pipe<crate::connection::ServerBufFactory>,
        ClientConnection,
    ) {
        let dir = crate::test_support::TempDir::new("capsules-dgram-purge");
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
        config.enable_dgram(true, 16, 16);

        let mut pipe =
            quiche::test_utils::Pipe::<crate::connection::ServerBufFactory>::with_config_and_buf(
                &mut config,
            )
            .unwrap();
        pipe.handshake().unwrap();

        let local: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        let peer: std::net::SocketAddr = "127.0.0.1:50001".parse().unwrap();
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

    #[test]
    fn purge_bound_udp_context_output_drops_closed_native_and_unstarted_capsules_only() {
        let (_pipe, mut client) = established_dgram_client();
        client.capsule_streams.insert(
            0,
            CapsuleStream::new_udp_bind(MAX_UDP_PAYLOAD, Default::default()),
        );
        client.capsule_streams.insert(
            4,
            CapsuleStream::new_udp_bind(MAX_UDP_PAYLOAD, Default::default()),
        );

        // Queue native QUIC datagrams for (stream 0, CID 2), (stream 0, CID 4), and (stream 4, CID 2).
        for (sid, cid) in [(0u64, 2u64), (0, 4), (4, 2)] {
            let mut raw = [0u8; 32];
            let qlen = varint::encode(sid / 4, &mut raw).unwrap();
            let mut cursor = &mut raw[qlen..];
            wire_udp_bind::encode_bound_datagram_payload(cid, None, b"nat", &mut cursor).unwrap();
            let n = 32 - cursor.len();
            client.quic.dgram_send(&raw[..n]).unwrap();
        }
        assert_eq!(client.quic.dgram_send_queue_len(), 3);

        // Front entry for CID 2 has offset > 0 (partially written), followed by a control capsule,
        // another unstarted CID 2 datagram, and an unstarted sibling CID 4 datagram.
        assert!(client.queue_bound_datagram_capsule(0, 2, None, b"partial-front"));
        client.capsule_streams.get_mut(&0).unwrap().offset = 3;
        assert!(client.queue_capsule_bytes(0, vec![0x12, 0x01, 0x02]));
        assert!(client.queue_bound_datagram_capsule(0, 2, None, b"queued-drop"));
        assert!(client.queue_bound_datagram_capsule(0, 4, None, b"sibling-keep"));

        let dropped_len = client.capsule_streams[&0].send[2].bytes.len();
        let total_before = client.capsule_send_bytes;
        let packets_before = client.capsule_send_packets;

        client.purge_bound_udp_context_output(0, 2);

        // Partial front (index 0), control capsule, and sibling CID 4 remain; unstarted CID 2 dropped.
        assert_eq!(client.capsule_streams[&0].send.len(), 3);
        assert_eq!(client.capsule_streams[&0].offset, 3);
        assert_eq!(client.capsule_send_bytes, total_before - dropped_len);
        assert_eq!(client.capsule_send_packets, packets_before - 1);

        // Native datagrams purged only for (stream 0, CID 2); sibling CID 4 and stream 4 CID 2 remain.
        assert_eq!(client.quic.dgram_send_queue_len(), 2);

        // Once front has offset == 0, purging removes even index 0 entries for closed CID 2.
        client.capsule_streams.get_mut(&0).unwrap().offset = 0;
        let front_len = client.capsule_streams[&0].send[0].bytes.len();
        client.purge_bound_udp_context_output(0, 2);
        assert_eq!(client.capsule_streams[&0].send.len(), 2);
        assert_eq!(
            client.capsule_send_bytes,
            total_before - dropped_len - front_len
        );
        assert_eq!(client.capsule_send_packets, packets_before - 2);

        client.purge_bound_udp_context_output(0, 4);
        assert_eq!(client.quic.dgram_send_queue_len(), 1);
        client.purge_bound_udp_context_output(4, 2);
        assert_eq!(client.quic.dgram_send_queue_len(), 0);
    }

    #[test]
    fn dst_h3_multi_stream_capsule_budgets_fin_and_close_purge_64_seeds() {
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

        struct StreamOracle {
            queue: VecDeque<(usize, Option<u64>)>,
            bytes: usize,
            offset: usize,
            finished: bool,
            is_bind: bool,
        }

        let payload_lens = [0usize, 1, 16, 128, 1200, 4096];
        let cids = [2u64, 4, 6];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x3b8f_4e21_c6a9_0d75);
            let mut client = client();
            let budget = crate::tunnel::udp::EarlyUdpBudget::default();
            let mut oracle: std::collections::BTreeMap<u64, StreamOracle> =
                std::collections::BTreeMap::new();
            let mut total_bytes = 0usize;
            let mut total_packets = 0usize;
            let mut early_total = 0usize;

            for step in 0usize..300 {
                let sid = (rng.next_u64() % 12) * 4;
                match rng.next_u64() % 10 {
                    0 | 1 => {
                        if let std::collections::btree_map::Entry::Vacant(slot) = oracle.entry(sid)
                        {
                            let kind = rng.next_u64() % 3;
                            let (stream, is_bind) = match kind {
                                0 => {
                                    let mut early = EarlyUdpDatagrams::new(budget.clone());
                                    let early_len = payload_lens
                                        [rng.next_u64() as usize % (payload_lens.len() - 1)];
                                    if early_total + early_len <= 64 * 1024
                                        && early.push(&vec![0x5a; early_len])
                                    {
                                        early_total += early_len;
                                    }
                                    (CapsuleStream::new_udp(MAX_UDP_PAYLOAD, early), false)
                                }
                                1 => {
                                    let mut early = EarlyUdpDatagrams::new(budget.clone());
                                    let early_len = payload_lens
                                        [rng.next_u64() as usize % (payload_lens.len() - 1)];
                                    if early_total + early_len <= 64 * 1024
                                        && early.push(&vec![0x6b; early_len])
                                    {
                                        early_total += early_len;
                                    }
                                    (CapsuleStream::new_udp_bind(MAX_UDP_PAYLOAD, early), true)
                                }
                                _ => (CapsuleStream::new_ip(1280), false),
                            };
                            client.capsule_streams.insert(sid, stream);
                            slot.insert(StreamOracle {
                                queue: VecDeque::new(),
                                bytes: 0,
                                offset: 0,
                                finished: false,
                                is_bind,
                            });
                        }
                    }
                    2 => {
                        if let Some(st) = oracle.get_mut(&sid) {
                            let len = 1 + (rng.next_u64() as usize % 64);
                            let ok = client.queue_capsule_bytes(sid, vec![0x12; len]);
                            let expect = !st.finished
                                && st.bytes + len <= MAX_STREAM_SEND_BYTES
                                && total_bytes + len <= MAX_CONNECTION_SEND_BYTES
                                && st.queue.len() < MAX_STREAM_SEND_PACKETS
                                && total_packets < MAX_CONNECTION_SEND_PACKETS;
                            assert_eq!(ok, expect, "seed={seed} step={step}");
                            if ok {
                                st.queue.push_back((len, None));
                                st.bytes += len;
                                total_bytes += len;
                                total_packets += 1;
                            }
                        }
                    }
                    3 | 4 => {
                        if let Some(st) = oracle.get_mut(&sid) {
                            let len = payload_lens[rng.next_u64() as usize % payload_lens.len()];
                            let payload = vec![0x42; len];
                            if st.is_bind {
                                let cid = cids[rng.next_u64() as usize % cids.len()];
                                let ok =
                                    client.queue_bound_datagram_capsule(sid, cid, None, &payload);
                                if ok {
                                    let entry_len = client.capsule_streams[&sid]
                                        .send
                                        .back()
                                        .unwrap()
                                        .bytes
                                        .len();
                                    st.queue.push_back((entry_len, Some(cid)));
                                    st.bytes += entry_len;
                                    total_bytes += entry_len;
                                    total_packets += 1;
                                } else {
                                    assert!(
                                        st.finished
                                            || st.bytes + len + 18 > MAX_STREAM_SEND_BYTES
                                            || total_bytes + len + 18 > MAX_CONNECTION_SEND_BYTES
                                            || st.queue.len() >= MAX_STREAM_SEND_PACKETS - 8
                                            || total_packets >= MAX_CONNECTION_SEND_PACKETS - 16,
                                        "seed={seed} step={step}: unexpected bound reject"
                                    );
                                }
                            } else {
                                let ok = client.queue_datagram_capsule(sid, &payload);
                                if ok {
                                    let entry_len = client.capsule_streams[&sid]
                                        .send
                                        .back()
                                        .unwrap()
                                        .bytes
                                        .len();
                                    st.queue.push_back((entry_len, None));
                                    st.bytes += entry_len;
                                    total_bytes += entry_len;
                                    total_packets += 1;
                                } else {
                                    assert!(
                                        st.finished
                                            || st.bytes + len + 17 > MAX_STREAM_SEND_BYTES
                                            || total_bytes + len + 17 > MAX_CONNECTION_SEND_BYTES
                                            || st.queue.len() >= MAX_STREAM_SEND_PACKETS
                                            || total_packets >= MAX_CONNECTION_SEND_PACKETS,
                                        "seed={seed} step={step}: unexpected datagram reject"
                                    );
                                }
                            }
                        }
                    }
                    5 | 6 => {
                        // Simulate partial write or full front drain (mirroring flush_capsule_output).
                        if let Some(st) = oracle.get_mut(&sid)
                            && let Some(&(front_len, _)) = st.queue.front()
                        {
                            let stream = client.capsule_streams.get_mut(&sid).unwrap();
                            let remain = front_len - st.offset;
                            if remain > 1 && (rng.next_u64() & 1) == 1 {
                                let wrote = 1 + (rng.next_u64() as usize % (remain - 1));
                                st.offset += wrote;
                                stream.offset = st.offset;
                            } else {
                                st.queue.pop_front();
                                st.bytes -= front_len;
                                st.offset = 0;
                                total_bytes -= front_len;
                                total_packets -= 1;
                                stream.send.pop_front();
                                stream.bytes -= front_len;
                                stream.offset = 0;
                                client.capsule_send_bytes -= front_len;
                                client.capsule_send_packets -= 1;
                                if stream.send.is_empty() {
                                    client.capsule_writable.remove(&sid);
                                }
                            }
                        }
                    }
                    7 => {
                        if let Some(st) = oracle.get_mut(&sid) {
                            let cid = cids[rng.next_u64() as usize % cids.len()];
                            let front_offset = st.offset;
                            client.purge_bound_udp_context_output(sid, cid);
                            let mut idx = 0usize;
                            st.queue.retain(|&(entry_len, entry_cid)| {
                                let purge =
                                    should_purge_queued_capsule(idx, front_offset, entry_cid, cid);
                                idx += 1;
                                if purge {
                                    st.bytes -= entry_len;
                                    total_bytes -= entry_len;
                                    total_packets -= 1;
                                }
                                !purge
                            });
                            if st.queue.is_empty() {
                                st.offset = 0;
                            }
                        }
                    }
                    8 => {
                        if let Some(st) = oracle.get_mut(&sid) {
                            let was_finished = st.finished;
                            let finished_count = client.finished_capsules.len();
                            client.mark_capsule_finished(sid);
                            st.finished = true;
                            if was_finished {
                                assert_eq!(client.finished_capsules.len(), finished_count);
                            } else {
                                assert_eq!(client.finished_capsules.len(), finished_count + 1);
                            }
                        }
                    }
                    _ => {
                        if let Some(st) = oracle.remove(&sid) {
                            let early_bytes = client.capsule_streams[&sid]
                                .early_udp_datagrams
                                .as_ref()
                                .map_or(0, EarlyUdpDatagrams::bytes);
                            client.remove_capsule_stream(sid);
                            total_bytes -= st.bytes;
                            total_packets -= st.queue.len();
                            early_total -= early_bytes;
                            assert!(!client.capsule_writable.contains(&sid));
                            assert!(!client.capsule_readable.contains(&sid));
                            assert!(!client.capsule_read_resumes.contains(&sid));
                            assert!(!client.finished_capsules.contains(&sid));
                        }
                    }
                }

                assert_eq!(
                    client.capsule_send_bytes, total_bytes,
                    "seed={seed} step={step}"
                );
                assert_eq!(
                    client.capsule_send_packets, total_packets,
                    "seed={seed} step={step}"
                );
                assert!(total_bytes <= MAX_CONNECTION_SEND_BYTES);
                assert!(total_packets <= MAX_CONNECTION_SEND_PACKETS);
                for (&id, st) in &oracle {
                    let stream = &client.capsule_streams[&id];
                    assert_eq!(stream.bytes, st.bytes, "seed={seed} step={step} sid={id}");
                    assert_eq!(
                        stream.send.len(),
                        st.queue.len(),
                        "seed={seed} step={step} sid={id}"
                    );
                    assert_eq!(stream.offset, st.offset, "seed={seed} step={step} sid={id}");
                }
            }

            let remaining: Vec<u64> = oracle.keys().copied().collect();
            for sid in remaining {
                client.remove_capsule_stream(sid);
            }
            assert_eq!(client.capsule_send_bytes, 0, "seed={seed}");
            assert_eq!(client.capsule_send_packets, 0, "seed={seed}");
            assert!(client.capsule_writable.is_empty(), "seed={seed}");
            assert!(client.finished_capsules.is_empty(), "seed={seed}");
            let mut probe = EarlyUdpDatagrams::new(budget);
            assert!(probe.push(&vec![0; 64 * 1024]), "seed={seed}");
        }
    }
}

#[cfg(test)]
mod serialization_test;
