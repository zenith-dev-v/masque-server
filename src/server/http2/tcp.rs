//! TCP CONNECT relay over one HTTP/2 stream.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::IoSlice;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, BufMut, Bytes, BytesMut};
use h2::Reason;
use h2::server::SendResponse;
use http::{Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tracing::{info, warn};

use super::ConnectionContext;
use super::support::{
    Activity, TunnelMetricsGuard, send_data, send_error_with_proxy_status, until_reset,
    wait_until_idle,
};
use crate::metrics::TunnelProtocol;
use crate::tunnel::tcp::{TcpSetupFailure, resolve_and_connect};
use crate::uri::TcpTarget;

const READ_CHUNK_SIZE: usize = 64 * 1024;
const H2_READ_BUFFERS: usize = 4;

struct H2ReadPool {
    returned: mpsc::Sender<BytesMut>,
}

struct H2TcpReadChunk {
    buffer: BytesMut,
    pool: Arc<H2ReadPool>,
}

impl AsRef<[u8]> for H2TcpReadChunk {
    fn as_ref(&self) -> &[u8] {
        &self.buffer
    }
}

impl Drop for H2TcpReadChunk {
    fn drop(&mut self) {
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.clear();
        let _ = self.pool.returned.try_send(buffer);
    }
}

enum RelayError {
    Target(std::io::Error),
    Http2(h2::Error),
}

impl From<h2::Error> for RelayError {
    fn from(error: h2::Error) -> Self {
        Self::Http2(error)
    }
}

fn take_response_chunk(buf: &mut BytesMut, pool: &Arc<H2ReadPool>) -> Bytes {
    // h2 charges the queued payload length. Hand off the slab directly when
    // the payload accounts for at least half of it and return it when h2 drops
    // the buffer; copy short reads so the slab remains reusable.
    if buf.len() >= READ_CHUNK_SIZE / 2 {
        let buffer = std::mem::take(buf);
        Bytes::from_owner(H2TcpReadChunk {
            buffer,
            pool: Arc::clone(pool),
        })
    } else {
        let data = Bytes::copy_from_slice(buf);
        buf.clear();
        data
    }
}

pub(super) async fn serve(
    stream_id: u32,
    target: TcpTarget,
    mut body: h2::RecvStream,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    tcp_policy: crate::policy::TargetPolicy,
    _tunnel_slot: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let setup = resolve_and_connect(
        target,
        &tcp_policy,
        Duration::from_secs(context.config.tcp_proxy.connect_timeout_secs),
        &context.resolver,
    );
    let Some(result) = until_reset(&mut respond, setup).await else {
        return Ok(());
    };
    let (stream, target_addr) = match result {
        Ok(connected) => connected,
        Err(TcpSetupFailure {
            status,
            reason,
            proxy_status,
        }) => {
            warn!(stream_id, %reason, "HTTP/2 TCP target setup failed");
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
            let include = context.config.tcp_proxy.include_proxy_status
                && (context.auth.is_some() || context.client_certs.is_some());
            send_error_with_proxy_status(&mut respond, status, proxy_status.filter(|_| include))?;
            return Ok(());
        }
    };

    let response = Response::builder().status(StatusCode::OK).body(())?;
    let mut send = respond.send_response(response, false)?;
    info!(stream_id, %target_addr, transport = "http2", "TCP tunnel established");
    let _metrics = TunnelMetricsGuard::new(Arc::clone(&context.metrics), TunnelProtocol::Tcp);
    let activity = Arc::new(Activity::new());
    let (mut target_read, mut target_write) = stream.into_split();

    let client_to_target = async {
        const MAX_WRITEV_CHUNKS: usize = 32;
        const RELEASE_BATCH_BYTES: usize = 64 * 1024;
        let mut pending: VecDeque<Bytes> = VecDeque::with_capacity(MAX_WRITEV_CHUNKS);
        let mut body_eof = false;
        let mut unreleased_capacity = 0usize;

        loop {
            while !body_eof && pending.len() < MAX_WRITEV_CHUNKS {
                enum PollChunk {
                    Chunk(Bytes),
                    Eof,
                    Empty,
                }
                let next = poll_fn(|cx| match body.poll_data(cx) {
                    std::task::Poll::Ready(Some(Ok(chunk))) => {
                        std::task::Poll::Ready(Ok(PollChunk::Chunk(chunk)))
                    }
                    std::task::Poll::Ready(Some(Err(err))) => std::task::Poll::Ready(Err(err)),
                    std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(PollChunk::Eof)),
                    std::task::Poll::Pending => {
                        if pending.is_empty() {
                            if unreleased_capacity > 0 {
                                let grant = std::mem::take(&mut unreleased_capacity);
                                if let Err(err) = body.flow_control().release_capacity(grant) {
                                    return std::task::Poll::Ready(Err(err));
                                }
                            }
                            std::task::Poll::Pending
                        } else {
                            std::task::Poll::Ready(Ok(PollChunk::Empty))
                        }
                    }
                })
                .await?;
                match next {
                    PollChunk::Chunk(chunk) => {
                        if !chunk.is_empty() {
                            pending.push_back(chunk);
                        }
                    }
                    PollChunk::Eof => body_eof = true,
                    PollChunk::Empty => break,
                }
            }

            if pending.is_empty() {
                if body_eof {
                    break;
                }
                continue;
            }

            while !pending.is_empty() {
                let mut iov = [IoSlice::new(&[]); MAX_WRITEV_CHUNKS];
                let mut count = 0usize;
                for chunk in pending.iter().take(MAX_WRITEV_CHUNKS) {
                    iov[count] = IoSlice::new(chunk);
                    count += 1;
                }
                let written = target_write
                    .write_vectored(&iov[..count])
                    .await
                    .map_err(RelayError::Target)?;
                if written == 0 {
                    return Err(RelayError::Target(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    )));
                }
                unreleased_capacity += written;
                let mut consumed = written;
                while consumed > 0 {
                    let front = pending.front_mut().expect("written bounded by queued");
                    if consumed >= front.len() {
                        consumed -= front.len();
                        pending.pop_front();
                    } else {
                        front.advance(consumed);
                        consumed = 0;
                    }
                }
            }
            activity.touch();
            if unreleased_capacity >= RELEASE_BATCH_BYTES {
                body.flow_control()
                    .release_capacity(std::mem::take(&mut unreleased_capacity))?;
            }
        }
        if unreleased_capacity > 0 {
            body.flow_control().release_capacity(unreleased_capacity)?;
        }
        target_write.shutdown().await.map_err(RelayError::Target)
    };
    let relay = async {
        tokio::pin!(client_to_target);
        {
            let target_to_client = async {
                let (returned, mut recycled) = mpsc::channel(H2_READ_BUFFERS);
                let pool = Arc::new(H2ReadPool { returned });
                let mut buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
                loop {
                    if buf.capacity() < READ_CHUNK_SIZE {
                        buf = recycled
                            .try_recv()
                            .ok()
                            .filter(|slab| slab.capacity() >= READ_CHUNK_SIZE)
                            .unwrap_or_else(|| BytesMut::with_capacity(READ_CHUNK_SIZE));
                    }
                    let mut chunk = (&mut buf).limit(READ_CHUNK_SIZE);
                    let read = tokio::select! {
                        // The request body stops reporting resets after upload FIN.
                        biased;
                        reset = poll_fn(|cx| send.poll_reset(cx)) => {
                            return Err(h2::Error::from(reset?).into());
                        }
                        read = target_read.read_buf(&mut chunk) => read.map_err(RelayError::Target)?,
                    };
                    if read == 0 {
                        send_data(&mut send, Bytes::new(), true).await?;
                        return Ok(());
                    }
                    activity.touch();
                    send_data(&mut send, take_response_chunk(&mut buf, &pool), false).await?;
                }
            };
            tokio::pin!(target_to_client);
            tokio::select! {
                result = &mut client_to_target => {
                    result?;
                    return target_to_client.await;
                }
                result = &mut target_to_client => result?,
            }
        }

        // After response FIN the upload may still be blocked writing to TCP.
        // Keep polling the reset until that remaining direction finishes.
        tokio::select! {
            biased;
            reset = poll_fn(|cx| send.poll_reset(cx)) => Err(h2::Error::from(reset?).into()),
            result = client_to_target => result,
        }
    };

    let result = tokio::select! {
        result = relay => result,
        _ = wait_until_idle(Arc::clone(&activity), context.config.server.tcp_tunnel_idle_timeout()) => {
            send.send_reset(Reason::CANCEL);
            return Ok(());
        }
    };
    match result {
        Ok(()) => Ok(()),
        Err(RelayError::Target(error)) => {
            // RFC 9113 §8.5 requires CONNECT_ERROR for errors on the target
            // TCP connection after the tunnel has been established.
            send.send_reset(Reason::CONNECT_ERROR);
            Err(error.into())
        }
        Err(RelayError::Http2(error)) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_short_reads_leave_the_slab_available_for_bulk_reads() {
        let (returned, mut recycled) = mpsc::channel(H2_READ_BUFFERS);
        let pool = Arc::new(H2ReadPool { returned });
        let mut buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
        let slab = buf.as_ptr();
        let mut queued = Vec::new();
        for (byte, len) in [(1, 1), (2, 64), (3, READ_CHUNK_SIZE / 2 - 1)] {
            buf.reserve(READ_CHUNK_SIZE);
            buf.resize(len, byte);
            queued.push(take_response_chunk(&mut buf, &pool));
            assert!(buf.is_empty());
            assert_eq!(buf.as_ptr(), slab);
            assert_eq!(buf.capacity(), READ_CHUNK_SIZE);
        }

        buf.resize(READ_CHUNK_SIZE, 4);
        let bulk = take_response_chunk(&mut buf, &pool);
        assert_eq!(buf.capacity(), 0);
        assert_eq!(bulk.as_ptr(), slab);
        assert_eq!(bulk.len(), READ_CHUNK_SIZE);
        assert!(recycled.try_recv().is_err());

        drop(bulk);
        let reused = recycled.try_recv().unwrap();
        assert_eq!(reused.as_ptr(), slab);
        assert_eq!(reused.capacity(), READ_CHUNK_SIZE);

        assert_eq!(&queued[0][..], &[1]);
        assert_eq!(&queued[1][..], &[2; 64]);
        assert_eq!(&queued[2][..], &[3; READ_CHUNK_SIZE / 2 - 1]);
    }
}
