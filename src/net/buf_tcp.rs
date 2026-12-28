//! Buffered TCP stream wrapper that coalesces consecutive small TLS records
//! into larger kernel `write()` calls and flushes explicitly on `poll_flush`.

use std::{
    io,
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

/// Fits four encrypted 16 KiB TLS records plus record headers in one `write()`.
pub(crate) const DEFAULT_TCP_WRITE_BUF_CAP: usize = 68 * 1024;

/// Coalesces consecutive `poll_write` calls into `DEFAULT_TCP_WRITE_BUF_CAP`-sized
/// kernel writes while flushing explicitly on `poll_flush` and `poll_shutdown`.
#[derive(Debug)]
pub(crate) struct BufWriteStream<S> {
    inner: S,
    write_buf: Vec<u8>,
    write_pos: usize,
}

pub(crate) type BufWriteTcpStream = BufWriteStream<TcpStream>;

impl<S> BufWriteStream<S> {
    /// Wrap `inner` with lazy write buffering that allocates on the first small write.
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }
}

impl<S> Deref for BufWriteStream<S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<S> DerefMut for BufWriteStream<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<S: AsyncWrite + Unpin> BufWriteStream<S> {
    fn flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BufWriteStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BufWriteStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let buffered = self.write_buf.len() - self.write_pos;
        if buffered > 0 && buffered + buf.len() > DEFAULT_TCP_WRITE_BUF_CAP {
            ready!(self.flush_buf(cx))?;
        }
        if self.write_buf.len() == self.write_pos && buf.len() >= DEFAULT_TCP_WRITE_BUF_CAP {
            self.write_buf.clear();
            self.write_pos = 0;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let buffered = self.write_buf.len() - self.write_pos;
        if self.write_pos > 0 && self.write_buf.len() + buf.len() > DEFAULT_TCP_WRITE_BUF_CAP {
            let write_pos = self.write_pos;
            self.write_buf.copy_within(write_pos.., 0);
            self.write_buf.truncate(buffered);
            self.write_pos = 0;
        }
        if self.write_buf.capacity() < DEFAULT_TCP_WRITE_BUF_CAP {
            let additional = DEFAULT_TCP_WRITE_BUF_CAP - self.write_buf.len();
            self.write_buf.reserve(additional);
        }
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_buf(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.flush_buf(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    struct RecordingWriter {
        chunks: Vec<usize>,
        pending_error_on_chunk: Option<usize>,
        partial_limit: usize,
        written: Vec<u8>,
        flushes: usize,
        shutdowns: usize,
        pending_once: bool,
    }

    impl RecordingWriter {
        fn new(partial_limit: usize) -> Self {
            Self {
                chunks: Vec::new(),
                pending_error_on_chunk: None,
                partial_limit,
                written: Vec::new(),
                flushes: 0,
                shutdowns: 0,
                pending_once: false,
            }
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending_once {
                self.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some(fail_at) = self.pending_error_on_chunk
                && self.chunks.len() == fail_at
            {
                self.pending_error_on_chunk = None;
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(self.partial_limit);
            self.chunks.push(take);
            self.written.extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns += 1;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn coalesces_small_writes_and_flushes_on_capacity_and_explicit_flush() {
        let writer = RecordingWriter::new(usize::MAX);
        let mut stream = BufWriteStream::new(writer);
        let mut expected = Vec::new();
        for i in 0..4 {
            let chunk = vec![(i + 1) as u8; 16 * 1024];
            expected.extend_from_slice(&chunk);
            stream.write_all(&chunk).await.unwrap();
        }
        assert!(stream.chunks.is_empty());

        let fifth = vec![5u8; 16 * 1024];
        expected.extend_from_slice(&fifth);
        stream.write_all(&fifth).await.unwrap();
        assert_eq!(stream.chunks, vec![64 * 1024]);

        stream.flush().await.unwrap();
        assert_eq!(stream.chunks, vec![64 * 1024, 16 * 1024]);
        assert_eq!(stream.flushes, 1);
        assert_eq!(stream.written, expected);
    }

    #[tokio::test]
    async fn handles_partial_inner_writes_and_compaction_across_pending_flushes() {
        let mut writer = RecordingWriter::new(10 * 1024);
        writer.pending_once = false;
        let mut stream = BufWriteStream::new(writer);

        let a = vec![0xau8; 40 * 1024];
        let b = vec![0xbu8; 40 * 1024];
        stream.write_all(&a).await.unwrap();
        stream.pending_once = true;
        stream.write_all(&b).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&a);
        expected.extend_from_slice(&b);
        assert_eq!(stream.written, expected);
        assert_eq!(stream.shutdowns, 1);
    }

    #[tokio::test]
    async fn zero_write_returns_write_zero_and_large_empty_buffer_passes_through() {
        let mut writer = RecordingWriter::new(usize::MAX);
        writer.pending_error_on_chunk = Some(0);
        let mut stream = BufWriteStream::new(writer);

        let large = vec![0x7u8; DEFAULT_TCP_WRITE_BUF_CAP];
        let err = stream.write_all(&large).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WriteZero);

        let mut ok_stream = BufWriteStream::new(RecordingWriter::new(usize::MAX));
        ok_stream.write_all(&large).await.unwrap();
        assert_eq!(ok_stream.chunks, vec![DEFAULT_TCP_WRITE_BUF_CAP]);
        assert!(ok_stream.write_buf.is_empty());
    }
}
