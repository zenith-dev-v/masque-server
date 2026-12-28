use std::borrow::Cow;

// Keep enough descriptors for a 16 KiB DATA frame of 64-byte UDP payloads.
// A burst of very short capsules must not pin its high-water mark on idle streams.
pub(super) const RETAINED_DATAGRAMS: usize = 256;

pub(super) fn recycle_stage(stage: &mut Vec<StagedDatagram>) {
    if stage.capacity() > RETAINED_DATAGRAMS {
        *stage = Vec::new();
    } else {
        stage.clear();
    }
}

pub(super) enum StagedDatagram {
    Chunk {
        chunk_idx: usize,
        start: usize,
        end: usize,
    },
    Owned {
        data: Vec<u8>,
        offset: usize,
    },
}

impl StagedDatagram {
    pub(super) fn from_cow(
        chunk_idx: usize,
        chunk: &[u8],
        payload: Cow<'_, [u8]>,
        context_len: usize,
        udp_len: usize,
    ) -> Self {
        match payload {
            Cow::Borrowed(slice) => {
                let base = slice.as_ptr() as usize - chunk.as_ptr() as usize;
                let start = base + context_len;
                let end = start + udp_len;
                debug_assert!(end <= chunk.len());
                Self::Chunk {
                    chunk_idx,
                    start,
                    end,
                }
            }
            Cow::Owned(data) => Self::Owned {
                data,
                offset: context_len,
            },
        }
    }

    #[inline]
    pub(super) fn as_slice<'a, B: AsRef<[u8]>>(&'a self, chunks: &'a [B]) -> &'a [u8] {
        match self {
            Self::Chunk {
                chunk_idx,
                start,
                end,
            } => &chunks[*chunk_idx].as_ref()[*start..*end],
            Self::Owned { data, offset } => &data[*offset..],
        }
    }
}
