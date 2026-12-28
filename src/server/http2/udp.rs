//! CONNECT-UDP relay over DATAGRAM capsules on one HTTP/2 stream.

mod stage;
use stage::{MAX_BATCH_CHUNKS, StagedDatagram, can_drain_more, recycle_chunks, recycle_stage};
#[cfg(test)]
use stage::{RETAINED_CHUNKS, RETAINED_DATAGRAMS};
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use bytes::BufMut;
use bytes::{Bytes, BytesMut};
use h2::Reason;
use h2::server::SendResponse;
use http::{Response, StatusCode};
use tokio::sync::OwnedSemaphorePermit;
#[cfg(not(target_os = "linux"))]
use tracing::debug;
use tracing::{info, warn};

use super::ConnectionContext;
use super::request::CAPSULE_PROTOCOL;
#[cfg(target_os = "linux")]
use super::support::CapsuleSlabPool;
use super::support::{
    Activity, TunnelMetricsGuard, send_data, send_error_with_proxy_status, until_reset,
    wait_until_idle,
};
use crate::capsule::datagram::DatagramCapsules;
use crate::capsule::decoder::DecodeError;
use crate::capsule::encoder;
use crate::metrics::{ShardMetrics, TunnelProtocol};
use crate::net::target_udp;
use crate::tunnel::udp::{Http2UdpTarget, connect_udp_target, udp_idle_timeout};
use crate::uri::UdpTarget;
use crate::varint;

const MAX_UDP_PAYLOAD: usize = 65_527;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BASE_RECV_BATCH_BYTES: usize = 64 * 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_ENCODED_BATCH_BYTES: usize = 64 * 1024;
#[cfg(not(target_os = "linux"))]
const RESPONSE_BATCH_PACKETS: usize = 16;
#[cfg(not(target_os = "linux"))]
const RESPONSE_BATCH_BYTES: usize = 4 * 1024;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn plan_recv_batch(
    max_payload: usize,
    budget: &Arc<tokio::sync::Semaphore>,
) -> (usize, Option<OwnedSemaphorePermit>) {
    let slot_stride = target_udp::TargetRecvBatch::slot_stride_for(max_payload);
    let base_slots = (BASE_RECV_BATCH_BYTES / slot_stride).clamp(1, target_udp::TARGET_BATCH_SIZE);
    if base_slots < target_udp::TARGET_BATCH_SIZE {
        let extra_bytes = (target_udp::TARGET_BATCH_SIZE - base_slots) * slot_stride;
        if let Ok(permit) = Arc::clone(budget).try_acquire_many_owned(extra_bytes as u32) {
            return (target_udp::TARGET_BATCH_SIZE, Some(permit));
        }
    }
    (base_slots, None)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
fn encoded_datagram_capsule_len(payload_len: usize) -> usize {
    // CAPSULE_DATAGRAM type (0x00, 1 B) + value length varint + Context ID (0x00, 1 B) + payload.
    let value_len = 1 + payload_len;
    1 + varint::encoded_len(value_len as u64).expect("UDP payload fits varint") + value_len
}

enum RelayError {
    Target(std::io::Error),
    Stream(h2::Error),
    Capsule(anyhow::Error),
}

impl From<std::io::Error> for RelayError {
    fn from(error: std::io::Error) -> Self {
        Self::Target(error)
    }
}

impl From<h2::Error> for RelayError {
    fn from(error: h2::Error) -> Self {
        Self::Stream(error)
    }
}

async fn send_target_datagram(
    socket: &tokio::net::UdpSocket,
    payload: &[u8],
    metrics: &ShardMetrics,
) -> std::io::Result<()> {
    match socket.send(payload).await {
        Ok(written) if written == payload.len() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "target UDP socket accepted a partial datagram",
        )),
        Err(error) if target_udp::is_message_too_large(&error) => {
            metrics.record_udp_target_send_oversize(1);
            Ok(())
        }
        Err(error) => Err(error),
    }
}

pub(super) async fn serve(
    stream_id: u32,
    target: UdpTarget,
    mut body: h2::RecvStream,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    udp_policy: crate::policy::TargetPolicy,
    _tunnel_slot: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let max_payload = context.config.http2.max_datagram_size.min(MAX_UDP_PAYLOAD);
    let setup = connect_udp_target(
        target,
        &udp_policy,
        Duration::from_secs(context.config.udp_proxy.connect_timeout_secs),
        context.config.udp_proxy.enable_udp_gso,
        max_payload,
        &context.resolver,
    );
    let Some(result) = until_reset(&mut respond, setup).await else {
        return Ok(());
    };
    let prepared = match result {
        Ok(prepared) => prepared,
        Err(failure) => {
            warn!(
                stream_id,
                status = failure.status,
                reason = %failure.reason,
                "HTTP/2 UDP target setup failed"
            );
            let status = StatusCode::from_u16(failure.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let include = context.config.udp_proxy.include_proxy_status
                && (context.auth.is_some() || context.client_certs.is_some());
            send_error_with_proxy_status(
                &mut respond,
                status,
                failure.proxy_status.filter(|_| include),
            )?;
            return Ok(());
        }
    };
    let Http2UdpTarget {
        send_socket,
        socket,
        target_addr,
        udp_gso,
    } = prepared.into_http2()?;
    #[cfg(target_os = "linux")]
    let mut udp_gso = udp_gso;
    #[cfg(not(target_os = "linux"))]
    let _ = (&send_socket, udp_gso);

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CAPSULE_PROTOCOL, "?1")
        .body(())?;
    let mut send = respond.send_response(response, false)?;
    info!(stream_id, %target_addr, transport = "http2", "UDP tunnel established");
    let _metrics = TunnelMetricsGuard::new(Arc::clone(&context.metrics), TunnelProtocol::Udp);
    let activity = Arc::new(Activity::new());
    // QUIC varints may encode Context ID zero in 1, 2, 4, or 8 bytes. Keep
    // framing headroom separate from the decoded UDP payload limit below.
    // As on HTTP/3, unknown capsule values are discarded incrementally, with
    // no allocation or datagram-size restriction (RFC 9297 Section 3.2).
    let mut decoder = DatagramCapsules::new(max_payload + 8);

    let client_to_target = async {
        let mut chunks: Vec<Bytes> = Vec::with_capacity(target_udp::TARGET_BATCH_SIZE);
        let mut stage = Vec::with_capacity(target_udp::TARGET_BATCH_SIZE);
        let mut unreleased_capacity = 0usize;
        loop {
            let mut saw_eof = false;
            let mut saw_pending = false;
            let mut missing_context = false;
            let mut oversized = false;
            let drain_result = std::future::poll_fn(|cx| {
                let mut any_chunk = false;
                let mut drained_bytes = 0usize;
                while can_drain_more(
                    stage.len(),
                    chunks.len(),
                    drained_bytes,
                    target_udp::TARGET_BATCH_SIZE,
                    MAX_BATCH_CHUNKS,
                    MAX_ENCODED_BATCH_BYTES,
                ) {
                    match body.poll_data(cx) {
                        std::task::Poll::Ready(Some(Ok(chunk))) => {
                            any_chunk = true;
                            let chunk_len = chunk.len();
                            drained_bytes += chunk_len;
                            unreleased_capacity += chunk_len;
                            let chunk_idx = chunks.len();
                            let decode_result = decoder.decode_cow_with(&chunk, |_, payload| {
                                let Ok((context_id, context_len)) =
                                    varint::decode(payload.as_ref())
                                else {
                                    missing_context = true;
                                    return Err(DecodeError::TooLarge { length: 0, max: 0 });
                                };
                                if context_id != 0 {
                                    return Ok(());
                                }
                                let udp_len = payload.len() - context_len;
                                if udp_len > max_payload {
                                    oversized = true;
                                    return Err(DecodeError::TooLarge {
                                        length: udp_len as u64,
                                        max: max_payload,
                                    });
                                }
                                stage.push(StagedDatagram::from_cow(
                                    chunk_idx,
                                    &chunk,
                                    payload,
                                    context_len,
                                    udp_len,
                                ));
                                Ok(())
                            });
                            chunks.push(chunk);
                            if missing_context {
                                return std::task::Poll::Ready(Err(RelayError::Capsule(
                                    anyhow::anyhow!("DATAGRAM capsule has no Context ID"),
                                )));
                            }
                            if oversized {
                                return std::task::Poll::Ready(Err(RelayError::Capsule(
                                    anyhow::anyhow!(
                                        "UDP payload exceeds configured HTTP/2 datagram limit"
                                    ),
                                )));
                            }
                            if let Err(error) = decode_result {
                                return std::task::Poll::Ready(Err(RelayError::Capsule(
                                    error.into(),
                                )));
                            }
                        }
                        std::task::Poll::Ready(Some(Err(error))) => {
                            return std::task::Poll::Ready(Err(RelayError::Stream(error)));
                        }
                        std::task::Poll::Ready(None) => {
                            saw_eof = true;
                            break;
                        }
                        std::task::Poll::Pending => {
                            if any_chunk {
                                saw_pending = true;
                                break;
                            }
                            if unreleased_capacity > 0
                                && let Err(error) = body
                                    .flow_control()
                                    .release_capacity(std::mem::take(&mut unreleased_capacity))
                            {
                                return std::task::Poll::Ready(Err(RelayError::Stream(error)));
                            }
                            return std::task::Poll::Pending;
                        }
                    }
                }
                std::task::Poll::Ready(Ok(()))
            })
            .await;
            drain_result?;
            let mut idx = 0;
            while idx < stage.len() {
                #[cfg(target_os = "linux")]
                {
                    use std::os::fd::AsRawFd;
                    let batch_end = (idx + target_udp::TARGET_BATCH_SIZE).min(stage.len());
                    let batch_len = batch_end - idx;
                    let mut batch = [b"".as_slice(); target_udp::TARGET_BATCH_SIZE];
                    for (dst, staged) in batch[..batch_len].iter_mut().zip(&stage[idx..batch_end]) {
                        *dst = staged.as_slice(&chunks);
                    }
                    match target_udp::send_mmsg(
                        send_socket.as_raw_fd(),
                        &batch[..batch_len],
                        udp_gso,
                    ) {
                        Ok(sent) => {
                            idx += sent;
                            if sent < batch_len {
                                send_target_datagram(
                                    &socket,
                                    stage[idx].as_slice(&chunks),
                                    &context.metrics,
                                )
                                .await?;
                                idx += 1;
                            }
                            continue;
                        }
                        Err(error) if udp_gso && target_udp::is_udp_gso_error(&error) => {
                            udp_gso = false;
                            warn!(
                                stream_id,
                                %error,
                                "HTTP/2 target UDP GSO unavailable, falling back to sendmmsg"
                            );
                            continue;
                        }
                        Err(error) if target_udp::is_message_too_large(&error) => {
                            context.metrics.record_udp_target_send_oversize(1);
                            idx += 1;
                            continue;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            send_target_datagram(
                                &socket,
                                stage[idx].as_slice(&chunks),
                                &context.metrics,
                            )
                            .await?;
                            idx += 1;
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    send_target_datagram(&socket, stage[idx].as_slice(&chunks), &context.metrics)
                        .await?;
                    idx += 1;
                }
            }
            if !stage.is_empty() {
                activity.touch();
                recycle_stage(&mut stage);
            }
            recycle_chunks(&mut chunks);
            if unreleased_capacity >= MAX_ENCODED_BATCH_BYTES || saw_pending || saw_eof {
                let grant = std::mem::take(&mut unreleased_capacity);
                if grant > 0 {
                    body.flow_control().release_capacity(grant)?;
                }
            }
            if saw_eof {
                if decoder.is_partial() {
                    return Err(RelayError::Capsule(anyhow::anyhow!(
                        "request ended with a truncated capsule"
                    )));
                }
                return Ok(());
            }
        }
    };

    let target_to_client = async {
        #[cfg(target_os = "linux")]
        {
            let (recv_slots, _batch_permit) =
                plan_recv_batch(max_payload, &context.shared.http2_udp_batch_budget);
            let mut batch = target_udp::TargetRecvBatch::with_slots(max_payload, recv_slots);
            let mut capsule_pool = CapsuleSlabPool::new();
            let mut capsules = BytesMut::new();
            loop {
                // Observe error-only readiness too: a connected UDP socket
                // receiving ICMP without queued payload signals ERROR alone.
                let received = match socket
                    .async_io(
                        tokio::io::Interest::READABLE | tokio::io::Interest::ERROR,
                        || {
                            use std::os::fd::AsRawFd;
                            target_udp::recv_mmsg(socket.as_raw_fd(), &mut batch)
                        },
                    )
                    .await
                {
                    Ok(received) => received,
                    Err(error) if target_udp::is_message_too_large(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                let mut slots = [b"".as_slice(); target_udp::TARGET_BATCH_SIZE];
                let mut slot_count = 0usize;
                for payload in batch.datagrams(received) {
                    slots[slot_count] = payload;
                    slot_count += 1;
                }
                context
                    .metrics
                    .record_udp_target_oversize(received - slot_count);
                let mut start = 0usize;
                while start < slot_count {
                    let mut chunk_bytes = encoded_datagram_capsule_len(slots[start].len());
                    let mut end = start + 1;
                    while end < slot_count {
                        let next_bytes = encoded_datagram_capsule_len(slots[end].len());
                        if chunk_bytes + next_bytes > MAX_ENCODED_BATCH_BYTES {
                            break;
                        }
                        chunk_bytes += next_bytes;
                        end += 1;
                    }
                    capsule_pool.prepare(&mut capsules, chunk_bytes);
                    for payload in &slots[start..end] {
                        encoder::encode_datagram_context_zero(payload, &mut capsules);
                    }
                    activity.touch();
                    send_data(&mut send, capsule_pool.take_chunk(&mut capsules), false).await?;
                    start = end;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // One extra byte detects a datagram larger than the configured limit;
            // never forward a silently truncated prefix.
            let recv_limit = max_payload + 1;
            let mut recv = BytesMut::with_capacity(recv_limit);
            let mut capsules = BytesMut::new();
            loop {
                recv.clear();
                match socket.recv_buf(&mut (&mut recv).limit(recv_limit)).await {
                    Ok(_) => {}
                    Err(error) if target_udp::is_message_too_large(&error) => continue,
                    Err(error) => return Err(error.into()),
                }
                // Drain only packets that are already ready. The final capsule can
                // cross the soft byte limit by at most one datagram. Flow control
                // is applied before reading another batch.
                let mut oversize = 0;
                for index in 0..RESPONSE_BATCH_PACKETS {
                    let read = recv.len();
                    if read <= max_payload {
                        if capsules.is_empty() {
                            capsules.reserve(read + 8);
                        }
                        encoder::encode_datagram_context_zero(&recv, &mut capsules);
                    } else {
                        oversize += 1;
                        debug!(
                            stream_id,
                            read, max_payload, "dropping oversized HTTP/2 target datagram"
                        );
                    }
                    if capsules.len() >= RESPONSE_BATCH_BYTES || index + 1 == RESPONSE_BATCH_PACKETS
                    {
                        break;
                    }
                    recv.clear();
                    match socket.try_recv_buf(&mut (&mut recv).limit(recv_limit)) {
                        Ok(_) => {}
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                || target_udp::is_message_too_large(&error) =>
                        {
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                context.metrics.record_udp_target_oversize(oversize);
                if !capsules.is_empty() {
                    activity.touch();
                    send_data(&mut send, std::mem::take(&mut capsules).freeze(), false).await?;
                }
            }
        }
    };

    let idle_timeout = udp_idle_timeout(context.config.server.udp_tunnel_idle_timeout());
    enum Completion {
        Client(Result<(), RelayError>),
        Target(Result<(), RelayError>),
        Idle,
    }
    let completion = tokio::select! {
        result = client_to_target => Completion::Client(result),
        result = target_to_client => Completion::Target(result),
        _ = wait_until_idle(Arc::clone(&activity), idle_timeout) => Completion::Idle,
    };
    match completion {
        Completion::Client(Ok(())) => {
            send_data(&mut send, Bytes::new(), true).await?;
        }
        Completion::Target(Ok(())) => unreachable!("target receive loop never completes cleanly"),
        Completion::Client(Err(error)) | Completion::Target(Err(error)) => {
            return match error {
                RelayError::Capsule(error) => {
                    send.send_reset(Reason::PROTOCOL_ERROR);
                    Err(error)
                }
                RelayError::Target(error) => {
                    send.send_reset(Reason::CONNECT_ERROR);
                    Err(error.into())
                }
                RelayError::Stream(error) => Err(error.into()),
            };
        }
        Completion::Idle => send.send_reset(Reason::CANCEL),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::sync::Semaphore;

    use super::*;

    #[test]
    fn recv_batch_budget_falls_back_to_64kib_baseline_when_exhausted() {
        let stride = target_udp::TargetRecvBatch::slot_stride_for(MAX_UDP_PAYLOAD);
        let budget = Arc::new(Semaphore::new((target_udp::TARGET_BATCH_SIZE - 1) * stride));

        let (slots, permit) = plan_recv_batch(MAX_UDP_PAYLOAD, &budget);
        assert_eq!(slots, target_udp::TARGET_BATCH_SIZE);
        assert!(permit.is_some());

        // While the shared pool is occupied, another max-payload tunnel drops
        // back to 1 slot (64 KiB) instead of 1 MiB.
        let (fallback_slots, fallback_permit) = plan_recv_batch(MAX_UDP_PAYLOAD, &budget);
        assert_eq!(fallback_slots, 1);
        assert!(fallback_permit.is_none());

        // Typical 1,350 B MTU tunnels fit all 16 slots inside 64 KiB without
        // touching the shared budget.
        let (mtu_slots, mtu_permit) = plan_recv_batch(1_350, &budget);
        assert_eq!(mtu_slots, target_udp::TARGET_BATCH_SIZE);
        assert!(mtu_permit.is_none());

        drop(permit);
        let (restored_slots, restored_permit) = plan_recv_batch(MAX_UDP_PAYLOAD, &budget);
        assert_eq!(restored_slots, target_udp::TARGET_BATCH_SIZE);
        assert!(restored_permit.is_some());
    }

    #[test]
    fn encoded_datagram_capsule_len_matches_encoder_across_varint_boundaries() {
        for len in [0, 61, 62, 63, 16_382, 16_383, MAX_UDP_PAYLOAD] {
            let payload = vec![0_u8; len];
            let mut encoded = BytesMut::new();
            encoder::encode_datagram_context_zero(&payload, &mut encoded);
            assert_eq!(
                encoded_datagram_capsule_len(len),
                encoded.len(),
                "len={len}"
            );
        }
    }

    #[test]
    fn udp_stage_releases_only_oversize_storage() {
        let mut stage = Vec::with_capacity(target_udp::TARGET_BATCH_SIZE);
        let mut decoder = DatagramCapsules::new(MAX_UDP_PAYLOAD + 8);
        for size in [64, 1, 0, 64] {
            let payload = vec![0x5a; size];
            let mut frame = Vec::new();
            encoder::encode_datagram_context_zero(&payload, &mut frame);
            let count = 16_384 / frame.len();
            let chunk = Bytes::from(frame.repeat(count));
            let chunks = [chunk.clone()];
            decoder
                .decode_cow_with(&chunk, |_, value| {
                    stage.push(StagedDatagram::from_cow(0, &chunk, value, 1, size));
                    Ok(())
                })
                .unwrap();
            assert_eq!(stage.len(), count);
            assert!(stage.iter().all(|item| item.as_slice(&chunks) == payload));
            let capacity = stage.capacity();
            recycle_stage(&mut stage);
            assert!(stage.is_empty());
            assert!(stage.capacity() <= RETAINED_DATAGRAMS);
            if size == 64 {
                assert_eq!(stage.capacity(), capacity, "keep normal batches warm");
            } else {
                assert!(capacity > RETAINED_DATAGRAMS);
                assert_eq!(stage.capacity(), 0);
            }
        }
    }

    #[test]
    fn staged_datagram_borrows_chunk_slices_and_handles_split_owned_payloads() {
        let mut first = BytesMut::new();
        encoder::encode_datagram_context_zero(b"hello", &mut first);
        encoder::encode_datagram_context_zero(b"", &mut first);
        let first_chunk = first.freeze();

        let mut split = BytesMut::new();
        encoder::encode_datagram_context_zero(b"split-datagram", &mut split);
        let split_chunk = split.freeze();
        let head = split_chunk.slice(..4);
        let tail = split_chunk.slice(4..);

        let first_chunks = [first_chunk.clone()];
        let mut decoder = DatagramCapsules::new(MAX_UDP_PAYLOAD + 8);
        let mut decoded_first = Vec::new();
        decoder
            .decode_cow_with(&first_chunk, |_, payload| {
                let (context_id, context_len) = varint::decode(payload.as_ref()).unwrap();
                assert_eq!(context_id, 0);
                let udp_len = payload.len() - context_len;
                decoded_first.push(StagedDatagram::from_cow(
                    0,
                    &first_chunk,
                    payload,
                    context_len,
                    udp_len,
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(decoded_first.len(), 2);
        assert_eq!(decoded_first[0].as_slice(&first_chunks), b"hello");
        assert_eq!(decoded_first[1].as_slice(&first_chunks), b"");

        let tail_chunks = [tail.clone()];
        let mut decoded_split = Vec::new();
        decoder
            .decode_cow_with(&head, |_, _| unreachable!("head is incomplete"))
            .unwrap();
        decoder
            .decode_cow_with(&tail, |_, payload| {
                let (context_id, context_len) = varint::decode(payload.as_ref()).unwrap();
                assert_eq!(context_id, 0);
                let udp_len = payload.len() - context_len;
                decoded_split.push(StagedDatagram::from_cow(
                    0,
                    &tail,
                    payload,
                    context_len,
                    udp_len,
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(decoded_split.len(), 1);
        assert_eq!(decoded_split[0].as_slice(&tail_chunks), b"split-datagram");
    }

    #[test]
    fn dst_http2_udp_multi_chunk_staging_and_flow_release_64_seeds() {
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

        let payload_lens = [0usize, 1, 13, 64, 512, 1200];

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0x51a9_e1d0_c4b7_22f3);
            let capsule_count = 40 + (rng.next_u64() as usize % 41);
            let mut wire = Vec::new();
            let mut expected: Vec<Vec<u8>> = Vec::new();

            for idx in 0..capsule_count {
                let kind = rng.next_u64() % 10;
                if kind < 7 {
                    let len = payload_lens[rng.next_u64() as usize % payload_lens.len()];
                    let mut payload = vec![0u8; len];
                    for (pos, byte) in payload.iter_mut().enumerate() {
                        *byte = ((seed as usize + idx + pos) & 0xff) as u8;
                    }
                    encoder::encode_datagram_context_zero(&payload, &mut wire);
                    expected.push(payload);
                } else if kind < 9 {
                    // Non-zero Context ID DATAGRAM capsule: ignored by context-0 relay.
                    let mut value = Vec::new();
                    varint::encode_to_vec(2, &mut value).unwrap();
                    value.extend_from_slice(&[0xa5; 5]);
                    varint::encode_to_vec(0x00, &mut wire).unwrap();
                    varint::encode_to_vec(value.len() as u64, &mut wire).unwrap();
                    wire.extend_from_slice(&value);
                } else {
                    // Unknown capsule type: skipped incrementally across chunk boundaries.
                    let skip_len = 1 + (rng.next_u64() as usize % 29);
                    varint::encode_to_vec(0x21, &mut wire).unwrap();
                    varint::encode_to_vec(skip_len as u64, &mut wire).unwrap();
                    wire.extend(std::iter::repeat_n(0x3c, skip_len));
                }
            }

            // Slice into random 1..=37 byte chunks so capsules frequently split across chunks.
            let mut input_chunks = Vec::new();
            let mut cursor = 0usize;
            while cursor < wire.len() {
                let take = (1 + (rng.next_u64() as usize % 37)).min(wire.len() - cursor);
                input_chunks.push(Bytes::copy_from_slice(&wire[cursor..cursor + take]));
                cursor += take;
            }

            let mut decoder = DatagramCapsules::new(MAX_UDP_PAYLOAD + 8);
            let mut stage: Vec<StagedDatagram> = Vec::with_capacity(target_udp::TARGET_BATCH_SIZE);
            let mut chunks: Vec<Bytes> = Vec::new();
            let mut actual: Vec<Vec<u8>> = Vec::new();
            let mut unreleased_capacity = 0usize;
            let mut total_released = 0usize;
            let mut next_chunk = 0usize;

            loop {
                let mut saw_pending = false;
                let mut saw_eof = false;
                let mut any_chunk = false;
                let mut drained_bytes = 0usize;

                while can_drain_more(
                    stage.len(),
                    chunks.len(),
                    drained_bytes,
                    target_udp::TARGET_BATCH_SIZE,
                    MAX_BATCH_CHUNKS,
                    MAX_ENCODED_BATCH_BYTES,
                ) {
                    if next_chunk >= input_chunks.len() {
                        saw_eof = true;
                        break;
                    }
                    // Periodically simulate Poll::Pending after at least one chunk.
                    if any_chunk && (rng.next_u64() & 7) == 0 {
                        saw_pending = true;
                        break;
                    }

                    let chunk = input_chunks[next_chunk].clone();
                    next_chunk += 1;
                    any_chunk = true;
                    drained_bytes += chunk.len();
                    unreleased_capacity += chunk.len();
                    let chunk_idx = chunks.len();
                    decoder
                        .decode_cow_with(&chunk, |_, payload| {
                            let (context_id, context_len) = varint::decode(payload.as_ref())
                                .expect("valid DATAGRAM context varint");
                            if context_id != 0 {
                                return Ok(());
                            }
                            let udp_len = payload.len() - context_len;
                            stage.push(StagedDatagram::from_cow(
                                chunk_idx,
                                &chunk,
                                payload,
                                context_len,
                                udp_len,
                            ));
                            Ok(())
                        })
                        .expect("decode_cow_with succeeds");
                    chunks.push(chunk);
                }

                assert!(
                    chunks.len() <= MAX_BATCH_CHUNKS,
                    "seed={seed}: chunks {} exceeded {MAX_BATCH_CHUNKS}",
                    chunks.len()
                );
                for staged in &stage {
                    actual.push(staged.as_slice(&chunks).to_vec());
                }
                if !stage.is_empty() {
                    recycle_stage(&mut stage);
                }
                assert!(stage.is_empty(), "seed={seed}");
                assert!(
                    stage.capacity() <= RETAINED_DATAGRAMS,
                    "seed={seed}: stage capacity {} exceeded {RETAINED_DATAGRAMS}",
                    stage.capacity()
                );
                recycle_chunks(&mut chunks);
                assert!(chunks.is_empty(), "seed={seed}");
                assert!(
                    chunks.capacity() <= RETAINED_CHUNKS,
                    "seed={seed}: chunks capacity {} exceeded {RETAINED_CHUNKS}",
                    chunks.capacity()
                );

                if unreleased_capacity >= MAX_ENCODED_BATCH_BYTES || saw_pending || saw_eof {
                    total_released += std::mem::take(&mut unreleased_capacity);
                }
                if saw_pending || saw_eof {
                    assert_eq!(unreleased_capacity, 0, "seed={seed}");
                }
                if saw_eof {
                    break;
                }
            }

            assert_eq!(unreleased_capacity, 0, "seed={seed}");
            assert_eq!(total_released, wire.len(), "seed={seed}");
            assert_eq!(actual, expected, "seed={seed}");
        }
    }

    #[test]
    fn udp_chunks_recycle_releases_oversize_storage_and_caps_tiny_frame_batches() {
        let mut oversize_chunks: Vec<Bytes> = Vec::with_capacity(RETAINED_CHUNKS * 4);
        oversize_chunks.push(Bytes::from_static(b"x"));
        recycle_chunks(&mut oversize_chunks);
        assert!(oversize_chunks.is_empty());
        assert_eq!(oversize_chunks.capacity(), 0);

        let mut warm_chunks: Vec<Bytes> = Vec::with_capacity(RETAINED_CHUNKS);
        warm_chunks.push(Bytes::from_static(b"y"));
        recycle_chunks(&mut warm_chunks);
        assert!(warm_chunks.is_empty());
        assert_eq!(warm_chunks.capacity(), RETAINED_CHUNKS);

        // Simulate 300 1-byte chunks carrying a skipped unknown capsule:
        // drain cutoff must stop at MAX_BATCH_CHUNKS before staging any datagram.
        let mut wire = Vec::new();
        varint::encode_to_vec(0x21, &mut wire).unwrap();
        varint::encode_to_vec(300, &mut wire).unwrap();
        wire.extend(std::iter::repeat_n(0xab, 300));
        let mut decoder = DatagramCapsules::new(MAX_UDP_PAYLOAD + 8);
        let mut chunks: Vec<Bytes> = Vec::new();
        let mut pos = 0usize;
        while pos < wire.len() {
            let mut drained_bytes = 0usize;
            while pos < wire.len()
                && can_drain_more(
                    0,
                    chunks.len(),
                    drained_bytes,
                    target_udp::TARGET_BATCH_SIZE,
                    MAX_BATCH_CHUNKS,
                    MAX_ENCODED_BATCH_BYTES,
                )
            {
                let chunk = Bytes::copy_from_slice(&wire[pos..pos + 1]);
                pos += 1;
                drained_bytes += 1;
                decoder
                    .decode_cow_with(&chunk, |_, _| unreachable!("unknown capsule skipped"))
                    .unwrap();
                chunks.push(chunk);
            }
            assert!(chunks.len() <= MAX_BATCH_CHUNKS);
            recycle_chunks(&mut chunks);
            assert!(chunks.is_empty());
            assert!(chunks.capacity() <= RETAINED_CHUNKS);
        }
    }
}
