/// Result of a non-blocking batched TUN write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunWriteOutcome {
    /// Every staged buffer in the batch was written.
    Written(usize),
    /// At least one write returned `WouldBlock`; the carried count records bytes
    /// written by earlier buffers in the batch when known.
    Backpressured(usize),
}

impl TunWriteOutcome {
    /// Bytes known to have been written in this batch.
    pub fn written_bytes(self) -> usize {
        match self {
            Self::Written(bytes) | Self::Backpressured(bytes) => bytes,
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn classify_nonblocking_write_result(
    result: std::io::Result<usize>,
) -> std::io::Result<TunWriteOutcome> {
    match result {
        Ok(written) => Ok(TunWriteOutcome::Written(written)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            Ok(TunWriteOutcome::Backpressured(0))
        }
        Err(error) => Err(error),
    }
}

#[cfg_attr(all(target_os = "linux", not(test)), allow(dead_code))]
pub(super) fn finish_nonblocking_write_batch(
    written: usize,
    backpressured: bool,
) -> TunWriteOutcome {
    if backpressured {
        TunWriteOutcome::Backpressured(written)
    } else {
        TunWriteOutcome::Written(written)
    }
}

/// Consume the staged prefix exactly once. A nonblocking write can accept
/// only part of it, so requeuing the original batch could duplicate packets.
pub(super) fn write_once(
    used: &mut usize,
    write: impl FnOnce(usize) -> std::io::Result<TunWriteOutcome>,
) -> std::io::Result<TunWriteOutcome> {
    match std::mem::take(used) {
        0 => Ok(TunWriteOutcome::Written(0)),
        count => write(count),
    }
}
