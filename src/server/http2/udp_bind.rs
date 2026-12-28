//! `CONNECT-UDP Bind` (`draft-ietf-masque-connect-udp-listen`) relay over one HTTP/2 stream.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{Reason, SendStream};
use http::{Response, StatusCode};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use super::ConnectionContext;
use super::request::{CAPSULE_PROTOCOL, CONNECT_UDP_BIND, PROXY_PUBLIC_ADDRESS};
use super::support::{
    Activity, CapsuleSlabPool, TunnelMetricsGuard, send_data, send_error_with_proxy_status,
    until_reset, wait_until_idle,
};
use crate::capsule::udp_bind::{UdpBindCapsuleEvent, UdpBindCapsules};
use crate::capsule::{CapsuleFrame, encoder};
use crate::metrics::TunnelProtocol;
use crate::net::target_udp;
use crate::policy::TargetPolicy;
use crate::tunnel::udp::udp_idle_timeout;
use crate::tunnel::udp_bind::state::{
    AssignOutcome, CloseOutcome, EgressDecision, IngressDecision, MAX_SEEN_CLIENT_CONTEXT_IDS,
    UdpBindContextTable, canonical_socket_addr, is_valid_unicast_udp_peer,
};
use crate::tunnel::udp_bind::{
    BoundUdpConfig, UdpRequestMode, assign_input_from_wire, setup_bound_udp_target,
};
use crate::varint;
use crate::wire_udp_bind::{
    MAX_BOUND_UDP_CONTEXT_HEADER_LEN, decode_uncompressed_payload, encode_bound_datagram_payload,
    encoded_bound_datagram_payload_len, format_proxy_public_address,
};

const MAX_UDP_PAYLOAD: usize = 65_527;
// Accommodate pipelined assignments before the writer gets its first poll.
// At most one additional reply can be in the flow-controlled writer.
const MAX_CONTROL_RESPONSES: usize = 128;
const INGRESS_QUEUE_CAPACITY: usize = 256;
const INGRESS_SLAB_BYTES: usize = 64 * 1024;
const MAX_ENCODED_BATCH_BYTES: usize = 64 * 1024;

fn encoded_bound_capsule_len(
    context_id: u64,
    uncompressed_peer: Option<SocketAddr>,
    payload_len: usize,
) -> Option<(usize, usize)> {
    let value_len = encoded_bound_datagram_payload_len(context_id, uncompressed_peer, payload_len)?;
    let len_varint = varint::encoded_len(value_len as u64).ok()?;
    Some((value_len, 1 + len_varint + value_len))
}

fn encode_bound_capsule_into(
    context_id: u64,
    uncompressed_peer: Option<SocketAddr>,
    payload: &[u8],
    value_len: usize,
    out: &mut BytesMut,
) -> bool {
    let _ = varint::encode_to_buf(crate::capsule::CAPSULE_DATAGRAM, out);
    let _ = varint::encode_to_buf(value_len as u64, out);
    encode_bound_datagram_payload(context_id, uncompressed_peer, payload, out).is_ok()
}

struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for task in self.0.drain(..) {
            task.abort();
        }
    }
}

enum RelayError {
    Target(std::io::Error),
    Stream(h2::Error),
    Protocol(anyhow::Error),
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

impl From<crate::capsule::decoder::DecodeError> for RelayError {
    fn from(error: crate::capsule::decoder::DecodeError) -> Self {
        Self::Protocol(error.into())
    }
}

pub(super) async fn serve(
    stream_id: u32,
    mode: UdpRequestMode,
    mut body: h2::RecvStream,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    udp_policy: TargetPolicy,
    _tunnel_slot: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let max_payload = context.config.http2.max_datagram_size.min(MAX_UDP_PAYLOAD);
    let bind_config = BoundUdpConfig {
        listener_ip: context.listen_addr.ip(),
        public_addresses: context.config.udp_proxy.bind_public_addresses.clone(),
        local_addresses: context.config.udp_proxy.bind_local_addresses.clone(),
        max_contexts: context.config.udp_proxy.bind_max_contexts,
    };
    let setup = setup_bound_udp_target(
        &mode,
        &udp_policy,
        &bind_config,
        Duration::from_secs(context.config.udp_proxy.connect_timeout_secs),
        &context.resolver,
    );
    let Some(result) = until_reset(&mut respond, setup).await else {
        return Ok(());
    };
    let bound = match result {
        Ok(bound) => bound,
        Err(failure) => {
            warn!(
                stream_id,
                status = failure.status,
                reason = %failure.reason,
                "HTTP/2 CONNECT-UDP Bind setup failed"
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

    let prepared = match bound.into_http2() {
        Ok(prepared) => prepared,
        Err(error) => {
            warn!(
                stream_id,
                %error,
                "failed to prepare HTTP/2 CONNECT-UDP Bind sockets"
            );
            let include = context.config.udp_proxy.include_proxy_status
                && (context.auth.is_some() || context.client_certs.is_some());
            send_error_with_proxy_status(
                &mut respond,
                StatusCode::BAD_GATEWAY,
                include.then_some("proxy_internal_error"),
            )?;
            return Ok(());
        }
    };
    let public_addr_header = format_proxy_public_address(&prepared.public_addresses);

    let (ingress_tx, mut ingress_rx) =
        mpsc::channel::<std::io::Result<(SocketAddr, Bytes)>>(INGRESS_QUEUE_CAPACITY);
    let mut recv_tasks = Vec::new();
    for recv_sock in [prepared.recv_v4, prepared.recv_v6].into_iter().flatten() {
        let tx = ingress_tx.clone();
        let metrics = Arc::clone(&context.metrics);
        let policy = prepared.policy.clone();
        recv_tasks.push(tokio::spawn(async move {
            let mut buffer = vec![0u8; max_payload + 1];
            let mut slab = BytesMut::with_capacity(INGRESS_SLAB_BYTES);
            loop {
                let (len, raw_peer) = match recv_sock.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    #[cfg(target_os = "linux")]
                    Err(error) if target_udp::is_message_too_large(&error) => continue,
                    Err(error) => {
                        let _ = tx.send(Err(error)).await;
                        return;
                    }
                };
                if len > max_payload {
                    metrics.record_udp_target_oversize(1);
                    continue;
                }
                let peer = canonical_socket_addr(raw_peer);
                if !is_valid_unicast_udp_peer(peer) || !policy.is_allowed_socket(peer) {
                    metrics.record_udp_bind_policy_drop(1);
                    continue;
                }
                let payload = if len <= INGRESS_SLAB_BYTES / 4 {
                    if slab.capacity() < len {
                        slab = BytesMut::with_capacity(INGRESS_SLAB_BYTES);
                    }
                    slab.extend_from_slice(&buffer[..len]);
                    slab.split().freeze()
                } else {
                    Bytes::copy_from_slice(&buffer[..len])
                };
                if tx.send(Ok((peer, payload))).await.is_err() {
                    return;
                }
            }
        }));
    }
    drop(ingress_tx);
    let _recv_guard = AbortOnDrop(recv_tasks);

    let tokio_v4 = prepared.send_v4;
    let tokio_v6 = prepared.send_v6;
    let has_v4 = tokio_v4.is_some();
    let has_v6 = tokio_v6.is_some();
    let policy = prepared.policy;
    let contexts = Arc::new(Mutex::new(UdpBindContextTable::new(
        prepared.initial_context_zero,
        prepared.max_contexts,
        MAX_SEEN_CLIENT_CONTEXT_IDS,
    )));

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CAPSULE_PROTOCOL, "?1")
        .header(CONNECT_UDP_BIND, "?1")
        .header(PROXY_PUBLIC_ADDRESS, public_addr_header.as_str())
        .body(())?;
    let mut send = respond.send_response(response, false)?;
    info!(
        stream_id,
        transport = "http2",
        public = %public_addr_header,
        "CONNECT-UDP Bind tunnel established"
    );

    let _metrics = TunnelMetricsGuard::new(Arc::clone(&context.metrics), TunnelProtocol::Udp);
    let activity = Arc::new(Activity::new());
    let mut decoder = UdpBindCapsules::new(max_payload + MAX_BOUND_UDP_CONTEXT_HEADER_LEN);
    let (control_tx, mut control_rx) = mpsc::channel::<Bytes>(MAX_CONTROL_RESPONSES);

    let client_to_target = {
        let contexts = Arc::clone(&contexts);
        let policy = policy.clone();
        let activity = Arc::clone(&activity);
        let metrics = Arc::clone(&context.metrics);
        async move {
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                let chunk_len = chunk.len();
                let events = decoder.decode(&chunk)?;

                for event in events {
                    match event {
                        UdpBindCapsuleEvent::Datagram(raw) => {
                            let (context_id, context_len) =
                                varint::decode(&raw).map_err(|e| RelayError::Protocol(e.into()))?;
                            let decision_target = {
                                let table = contexts.lock().expect("udp bind table poisoned");
                                match table.resolve_egress(
                                    context_id,
                                    &raw[context_len..],
                                    max_payload,
                                    decode_uncompressed_payload,
                                    |peer| policy.is_allowed_socket(peer),
                                    |is_v4| if is_v4 { has_v4 } else { has_v6 },
                                ) {
                                    EgressDecision::Forward { peer, udp_payload } => {
                                        let offset = raw.len() - udp_payload.len();
                                        Ok(Some((peer, offset)))
                                    }
                                    EgressDecision::DropPolicy => {
                                        metrics.record_udp_bind_policy_drop(1);
                                        Ok(None)
                                    }
                                    EgressDecision::DropMalformedPayload
                                    | EgressDecision::DropUnknownContext => Ok(None),
                                    EgressDecision::AbortStream => {
                                        Err(RelayError::Protocol(anyhow::anyhow!(
                                            "invalid Context ID {context_id} or oversized payload on bound UDP datagram"
                                        )))
                                    }
                                }
                            }?;
                            if let Some((peer, offset)) = decision_target {
                                activity.touch();
                                let sock = if peer.is_ipv4() {
                                    tokio_v4.as_ref()
                                } else {
                                    tokio_v6.as_ref()
                                };
                                if let Some(sock) = sock {
                                    match sock.send_to(&raw[offset..], peer).await {
                                        Ok(written) if written == raw.len() - offset => {}
                                        Ok(_) => {
                                            return Err(RelayError::Target(std::io::Error::new(
                                                std::io::ErrorKind::WriteZero,
                                                "bound UDP socket accepted partial datagram",
                                            )));
                                        }
                                        Err(err) if target_udp::is_message_too_large(&err) => {
                                            metrics.record_udp_target_send_oversize(1);
                                        }
                                        Err(err) => return Err(err.into()),
                                    }
                                }
                            }
                        }
                        UdpBindCapsuleEvent::Control(frame) => {
                            let reply = {
                                let mut table = contexts.lock().expect("udp bind table poisoned");
                                match frame {
                                    CapsuleFrame::CompressionAssign(assign) => {
                                        let outcome = table.on_compression_assign(
                                            assign_input_from_wire(assign),
                                            |peer| policy.is_allowed_socket(peer),
                                            |is_v4| if is_v4 { has_v4 } else { has_v6 },
                                        );
                                        // The reader is the only producer. The writer can only
                                        // increase the available capacity between here and try_send.
                                        match outcome.with_reply_capacity(control_tx.capacity()) {
                                            AssignOutcome::Ack(id) => {
                                                let mut out = Vec::with_capacity(12);
                                                encoder::encode_compression_ack(id, &mut out);
                                                Some(Bytes::from(out))
                                            }
                                            AssignOutcome::ClosePolicy(id) => {
                                                metrics.record_udp_bind_policy_drop(1);
                                                let mut out = Vec::with_capacity(12);
                                                encoder::encode_compression_close(id, &mut out);
                                                Some(Bytes::from(out))
                                            }
                                            AssignOutcome::CloseCapacityOrFamily(id) => {
                                                let mut out = Vec::with_capacity(12);
                                                encoder::encode_compression_close(id, &mut out);
                                                Some(Bytes::from(out))
                                            }
                                            AssignOutcome::AbortStream => {
                                                return Err(RelayError::Protocol(anyhow::anyhow!(
                                                    "invalid COMPRESSION_ASSIGN or control reply queue full"
                                                )));
                                            }
                                        }
                                    }
                                    CapsuleFrame::CompressionAck(id) => {
                                        let _ = table.on_compression_ack(id);
                                        return Err(RelayError::Protocol(anyhow::anyhow!(
                                            "unsolicited client COMPRESSION_ACK"
                                        )));
                                    }
                                    CapsuleFrame::CompressionClose(id) => {
                                        match table.on_compression_close(id) {
                                            CloseOutcome::AbortStream => {
                                                return Err(RelayError::Protocol(anyhow::anyhow!(
                                                    "invalid client COMPRESSION_CLOSE"
                                                )));
                                            }
                                            CloseOutcome::Closed | CloseOutcome::AlreadyClosed => {
                                                None
                                            }
                                        }
                                    }
                                    _ => None,
                                }
                            };
                            activity.touch();
                            if let Some(reply) = reply {
                                control_tx.try_send(reply).map_err(|_| {
                                    RelayError::Protocol(anyhow::anyhow!(
                                        "failed to queue CONNECT-UDP Bind control reply"
                                    ))
                                })?;
                            }
                        }
                    }
                }
                body.flow_control().release_capacity(chunk_len)?;
            }
            if decoder.is_partial() {
                return Err(RelayError::Protocol(anyhow::anyhow!(
                    "request ended with a truncated capsule"
                )));
            }
            drop(control_tx);
            Ok::<_, RelayError>(())
        }
    };

    let target_to_client = async {
        let mut control_open = true;
        let mut capsule_pool = CapsuleSlabPool::new();
        let mut response_capsules = BytesMut::new();
        let mut capsule_lens: Vec<usize> = Vec::new();
        let mut pending_packet: Option<(SocketAddr, Bytes)> = None;
        loop {
            if !control_open {
                return Ok::<_, RelayError>(());
            }
            let packet = if let Some(packet) = pending_packet.take() {
                match control_rx.try_recv() {
                    Ok(control) => {
                        pending_packet = Some(packet);
                        send_data(&mut send, control, false).await?;
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        control_open = false;
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => packet,
                }
            } else {
                tokio::select! {
                    biased;
                    control = control_rx.recv(), if control_open => {
                        match control {
                            Some(frame) => send_data(&mut send, frame, false).await?,
                            None => control_open = false,
                        }
                        continue;
                    }
                    inbound = ingress_rx.recv(), if control_open => {
                        match inbound {
                            Some(Ok(packet)) => packet,
                            Some(Err(err)) => return Err(RelayError::Target(err)),
                            None => {
                                return Err(RelayError::Target(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    "bound UDP receive path closed",
                                )));
                            }
                        }
                    }
                }
            };
            let resolve = |peer: SocketAddr| {
                let table = contexts.lock().expect("udp bind table poisoned");
                table.resolve_ingress(peer, |p| policy.is_allowed_socket(p))
            };
            let (peer, payload) = packet;
            let (first_context_id, first_uncompressed_peer) = match resolve(peer) {
                IngressDecision::ForwardCompressed { context_id } => (context_id, None),
                IngressDecision::ForwardUncompressed { context_id, peer } => {
                    (context_id, Some(peer))
                }
                IngressDecision::DropPolicy => {
                    context.metrics.record_udp_bind_policy_drop(1);
                    continue;
                }
                IngressDecision::DropNoContext => {
                    context.metrics.record_udp_bind_no_context_drop(1);
                    continue;
                }
            };
            let Some((first_value_len, first_capsule_len)) =
                encoded_bound_capsule_len(first_context_id, first_uncompressed_peer, payload.len())
            else {
                context.metrics.record_udp_target_oversize(1);
                continue;
            };
            capsule_pool.prepare(&mut response_capsules, first_capsule_len.max(16 * 1024));
            capsule_lens.clear();
            if !encode_bound_capsule_into(
                first_context_id,
                first_uncompressed_peer,
                &payload,
                first_value_len,
                &mut response_capsules,
            ) {
                response_capsules.clear();
                continue;
            }
            capsule_lens.push(first_capsule_len);
            while response_capsules.len() < MAX_ENCODED_BATCH_BYTES
                && control_rx.is_empty()
                && !control_rx.is_closed()
            {
                let (next_peer, next_payload) = match ingress_rx.try_recv() {
                    Ok(Ok(packet)) => packet,
                    Ok(Err(err)) => return Err(RelayError::Target(err)),
                    Err(mpsc::error::TryRecvError::Empty)
                    | Err(mpsc::error::TryRecvError::Disconnected) => break,
                };
                let (next_context_id, next_uncompressed_peer) = match resolve(next_peer) {
                    IngressDecision::ForwardCompressed { context_id } => (context_id, None),
                    IngressDecision::ForwardUncompressed { context_id, peer } => {
                        (context_id, Some(peer))
                    }
                    IngressDecision::DropPolicy => {
                        context.metrics.record_udp_bind_policy_drop(1);
                        continue;
                    }
                    IngressDecision::DropNoContext => {
                        context.metrics.record_udp_bind_no_context_drop(1);
                        continue;
                    }
                };
                if next_context_id != first_context_id {
                    pending_packet = Some((next_peer, next_payload));
                    break;
                }
                let Some((next_value_len, next_capsule_len)) = encoded_bound_capsule_len(
                    next_context_id,
                    next_uncompressed_peer,
                    next_payload.len(),
                ) else {
                    context.metrics.record_udp_target_oversize(1);
                    continue;
                };
                if response_capsules.len().saturating_add(next_capsule_len)
                    > MAX_ENCODED_BATCH_BYTES
                {
                    pending_packet = Some((next_peer, next_payload));
                    break;
                }
                let before = response_capsules.len();
                response_capsules.reserve(next_capsule_len);
                if encode_bound_capsule_into(
                    next_context_id,
                    next_uncompressed_peer,
                    &next_payload,
                    next_value_len,
                    &mut response_capsules,
                ) {
                    capsule_lens.push(next_capsule_len);
                } else {
                    response_capsules.truncate(before);
                }
            }
            activity.touch();
            send_bound_datagram_data(
                &mut send,
                capsule_pool.take_chunk(&mut response_capsules),
                &capsule_lens,
                first_context_id,
                &contexts,
            )
            .await?;
        }
    };

    let idle_timeout = udp_idle_timeout(context.config.server.udp_tunnel_idle_timeout());
    let idle = wait_until_idle(Arc::clone(&activity), idle_timeout);
    enum Completion {
        Finished(Result<(), RelayError>),
        Idle,
    }
    let outcome = tokio::select! {
        res = async { tokio::try_join!(client_to_target, target_to_client).map(|_| ()) } => {
            Completion::Finished(res)
        }
        _ = idle => Completion::Idle,
    };

    match outcome {
        Completion::Finished(Ok(())) => {
            send_data(&mut send, Bytes::new(), true).await?;
            Ok(())
        }
        Completion::Idle => {
            send.send_reset(Reason::CANCEL);
            Ok(())
        }
        Completion::Finished(Err(RelayError::Protocol(err))) => {
            send.send_reset(Reason::PROTOCOL_ERROR);
            Err(err)
        }
        Completion::Finished(Err(RelayError::Target(err))) => {
            send.send_reset(Reason::CONNECT_ERROR);
            Err(err.into())
        }
        Completion::Finished(Err(RelayError::Stream(err))) => Err(err.into()),
    }
}

/// Send one or more coalesced bound DATAGRAM capsules for `context_id` over
/// HTTP/2 flow control, re-checking whether `context_id` was closed while
/// waiting for stream capacity so unstarted capsules are purged at capsule
/// boundaries without truncating any already-started capsule
/// (`draft-ietf-masque-connect-udp-listen` §3.3).
async fn send_bound_datagram_data(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    capsule_lens: &[usize],
    context_id: u64,
    contexts: &Mutex<UdpBindContextTable>,
) -> Result<(), h2::Error> {
    let mut capsule_idx = 0usize;
    let mut in_capsule_remaining = 0usize;
    while data.has_remaining() {
        send.reserve_capacity(data.remaining());
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| h2::Error::from(Reason::STREAM_CLOSED))??;
        let active = contexts
            .lock()
            .expect("udp bind table poisoned")
            .is_context_active(context_id);
        if !active {
            if in_capsule_remaining == 0 {
                // At a capsule boundary (byte 0 of the next capsule has not
                // been written yet): reclaim the unbuffered capacity
                // reservation before returning, otherwise a subsequent smaller
                // send hits Ordering::Less in h2 without clearing
                // send_capacity_inc and can stall poll_capacity.
                send.reserve_capacity(0);
                return Ok(());
            }
            // Mid-capsule: finish only the already-started capsule and drop
            // all subsequent coalesced capsules in this batch, reclaiming
            // their reserved capacity right away so subsequent smaller sends
            // do not hit Ordering::Less in h2 and stall poll_capacity.
            if data.len() > in_capsule_remaining {
                data.truncate(in_capsule_remaining);
                send.reserve_capacity(in_capsule_remaining);
            }
        }
        let take = capacity.min(data.remaining());
        let chunk = if take == data.len() {
            std::mem::take(&mut data)
        } else {
            data.split_to(take)
        };
        send.send_data(chunk, false)?;
        let mut consumed = take;
        while consumed > 0 {
            if in_capsule_remaining == 0 {
                in_capsule_remaining = capsule_lens[capsule_idx];
                capsule_idx += 1;
            }
            let step = consumed.min(in_capsule_remaining);
            in_capsule_remaining -= step;
            consumed -= step;
        }
    }
    Ok(())
}
