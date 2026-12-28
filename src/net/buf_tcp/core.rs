//! Pure buffered-write coalescing state machine shared with Kani proofs.

/// Backing storage abstraction allowing `Vec<u8>` in production and fixed
/// stack storage under Kani without duplicating `WriteBufferCore`.
pub(crate) trait WriteBufferStorage<const CAP: usize> {
    fn as_slice(&self) -> &[u8];
    fn len(&self) -> usize;
    fn clear(&mut self);
    fn compact_from(&mut self, pos: usize, remaining: usize);
    fn extend_from_slice(&mut self, data: &[u8]);
}

impl<const CAP: usize> WriteBufferStorage<CAP> for Vec<u8> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.as_slice()
    }

    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }

    #[inline]
    fn clear(&mut self) {
        Vec::clear(self);
    }

    #[inline]
    fn compact_from(&mut self, pos: usize, remaining: usize) {
        self.copy_within(pos.., 0);
        self.truncate(remaining);
    }

    #[inline]
    fn extend_from_slice(&mut self, data: &[u8]) {
        if self.capacity() < CAP {
            let additional = CAP - self.len();
            self.reserve(additional);
        }
        Vec::extend_from_slice(self, data);
    }
}

/// Bounded contiguous write buffer that coalesces small writes into chunks up
/// to `CAP` bytes, passes large writes straight through when empty, and
/// compacts consumed prefixes across partial flushes.
#[derive(Debug)]
pub(crate) struct WriteBufferCore<const CAP: usize, S = Vec<u8>> {
    buf: S,
    pos: usize,
}

impl<const CAP: usize> WriteBufferCore<CAP, Vec<u8>> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl<const CAP: usize, S: WriteBufferStorage<CAP>> WriteBufferCore<CAP, S> {
    #[cfg(kani)]
    pub(crate) const fn with_storage(buf: S) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub(crate) fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    #[cfg(kani)]
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    #[cfg(kani)]
    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub(crate) fn pending_slice(&self) -> &[u8] {
        &self.buf.as_slice()[self.pos..]
    }

    #[inline]
    pub(crate) fn needs_flush_before(&self, incoming_len: usize) -> bool {
        let buffered = self.buffered();
        buffered > 0 && buffered.saturating_add(incoming_len) > CAP
    }

    #[inline]
    pub(crate) fn can_passthrough(&mut self, incoming_len: usize) -> bool {
        if self.buf.len() == self.pos && incoming_len >= CAP {
            self.buf.clear();
            self.pos = 0;
            true
        } else {
            false
        }
    }

    /// Advance the flushed cursor by `written` bytes (clamped to buffered bytes).
    /// Resets the buffer when all buffered bytes are drained.
    pub(crate) fn advance_flushed(&mut self, written: usize) {
        let advance = written.min(self.buffered());
        self.pos += advance;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    /// Append `data` into the buffer, compacting consumed prefix bytes when
    /// needed so `self.buf.len() <= CAP`. Returns `false` if `data` does not
    /// fit without flushing first.
    pub(crate) fn append(&mut self, data: &[u8]) -> bool {
        let buffered = self.buffered();
        if buffered.saturating_add(data.len()) > CAP {
            return false;
        }
        if self.pos > 0 && self.buf.len().saturating_add(data.len()) > CAP {
            let pos = self.pos;
            self.buf.compact_from(pos, buffered);
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
        true
    }

    #[cfg(any(kani, test))]
    pub(crate) fn check_invariants(&self) {
        assert!(self.pos <= self.buf.len());
        assert!(self.buf.len() <= CAP);
    }
}
