//! Pure RFC 9250 DoQ stream multiplexing and response framing state machine.

use std::collections::VecDeque;

use crate::fxhash::FxHashMap;

pub(crate) const MAX_DNS_FRAMED_PAYLOAD: usize = 65_535;
pub(crate) const MIN_DNS_MESSAGE_BYTES: usize = 12;

/// Stream-level failure produced by `DoqMuxCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoqFrameError {
    Oversized,
    TooShort,
    Truncated,
}

/// Outcome of appending received bytes to a single active DoQ stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DoqRecvStep {
    NeedMore,
    Complete(Vec<u8>),
    Error(DoqFrameError),
}

pub(crate) struct DoqPending<W> {
    pub(crate) framed_query: Vec<u8>,
    pub(crate) waiter: W,
}

pub(crate) struct DoqActive<W> {
    pub(crate) framed_query: Vec<u8>,
    pub(crate) written: usize,
    pub(crate) resp_buf: Vec<u8>,
    pub(crate) waiter: W,
}

/// Pure multiplexing core shared between `run_doq_connection` and Sans-IO DST.
pub(crate) struct DoqMuxCore<W> {
    next_stream_id: u64,
    max_in_flight: usize,
    pub(crate) queued: VecDeque<DoqPending<W>>,
    pub(crate) active: FxHashMap<u64, DoqActive<W>>,
    pub(crate) rx_closed: bool,
}

impl<W> DoqMuxCore<W> {
    pub(crate) fn new(max_in_flight: usize) -> Self {
        Self {
            next_stream_id: 0,
            max_in_flight,
            queued: VecDeque::new(),
            active: FxHashMap::default(),
            rx_closed: false,
        }
    }

    #[inline]
    pub(crate) fn is_idle(&self) -> bool {
        self.active.is_empty() && self.queued.is_empty()
    }

    #[inline]
    pub(crate) fn enqueue(&mut self, query: DoqPending<W>) {
        self.queued.push_back(query);
    }

    /// Drop queued queries whose callers already disconnected.
    pub(crate) fn drop_cancelled_queued(&mut self, mut is_cancelled: impl FnMut(&W) -> bool) {
        self.queued.retain(|pending| !is_cancelled(&pending.waiter));
    }

    #[inline]
    pub(crate) fn can_assign_stream(&self) -> bool {
        !self.queued.is_empty() && self.active.len() < self.max_in_flight
    }

    #[inline]
    pub(crate) fn peek_stream_id(&self) -> u64 {
        self.next_stream_id
    }

    /// Promote the front queued query into `active` at `next_stream_id` with
    /// `written` initial bytes accepted by QUIC.
    pub(crate) fn activate_front(&mut self, written: usize) -> u64 {
        let pending = self.queued.pop_front().expect("checked non-empty");
        let stream_id = self.next_stream_id;
        self.next_stream_id += 4;
        self.active.insert(
            stream_id,
            DoqActive {
                framed_query: pending.framed_query,
                written,
                resp_buf: Vec::new(),
                waiter: pending.waiter,
            },
        );
        stream_id
    }

    /// Pop and return the front queued query when stream creation fails fatally.
    pub(crate) fn pop_front_queued(&mut self) -> Option<DoqPending<W>> {
        self.queued.pop_front()
    }

    /// Returns `true` when `quiche::Error::StreamLimit` leaves the connection
    /// unable to make forward progress (zero active streams to replenish credit).
    #[inline]
    pub(crate) fn stream_limit_is_fatal(&self) -> bool {
        self.active.is_empty()
    }

    /// Append bytes from a readable QUIC stream and parse the RFC 9250 2-byte
    /// length prefix (`12..=65535`).
    pub(crate) fn push_stream_bytes(
        &mut self,
        stream_id: u64,
        chunk: &[u8],
        fin: bool,
    ) -> Option<DoqRecvStep> {
        let state = self.active.get_mut(&stream_id)?;
        if state.resp_buf.len().saturating_add(chunk.len()) > 2 + MAX_DNS_FRAMED_PAYLOAD {
            return Some(DoqRecvStep::Error(DoqFrameError::Oversized));
        }
        state.resp_buf.extend_from_slice(chunk);
        if state.resp_buf.len() >= 2 {
            let expected_len =
                usize::from(u16::from_be_bytes([state.resp_buf[0], state.resp_buf[1]]));
            if expected_len < MIN_DNS_MESSAGE_BYTES {
                return Some(DoqRecvStep::Error(DoqFrameError::TooShort));
            }
            if state.resp_buf.len() >= 2 + expected_len {
                return Some(DoqRecvStep::Complete(
                    state.resp_buf[2..2 + expected_len].to_vec(),
                ));
            }
        }
        if fin {
            return Some(DoqRecvStep::Error(DoqFrameError::Truncated));
        }
        Some(DoqRecvStep::NeedMore)
    }

    pub(crate) fn remove_active(&mut self, stream_id: u64) -> Option<DoqActive<W>> {
        self.active.remove(&stream_id)
    }

    /// Drain every remaining active and queued waiter on fatal close/teardown.
    pub(crate) fn drain_all(&mut self, mut on_waiter: impl FnMut(W)) {
        for (_, state) in self.active.drain() {
            on_waiter(state.waiter);
        }
        while let Some(pending) = self.queued.pop_front() {
            on_waiter(pending.waiter);
        }
    }
}

#[cfg(test)]
mod dst_tests {
    use super::*;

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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Outcome {
        Complete,
        FrameErr(DoqFrameError),
        Failed,
        Cancelled,
    }

    #[test]
    fn dst_doq_mux_core_chaos_64_seeds() {
        for seed in 0..64u64 {
            let mut rng = SplitMix64(seed.wrapping_add(0xd09_057a));
            let max_in_flight = 1 + (rng.next_u64() as usize % 8);
            let mut core: DoqMuxCore<usize> = DoqMuxCore::new(max_in_flight);
            let mut expected: Vec<Option<Vec<u8>>> = Vec::new();
            let mut outcomes: Vec<Option<Outcome>> = Vec::new();
            let mut cancelled: Vec<bool> = Vec::new();
            let mut last_stream_id: Option<u64> = None;

            let mut fatal_closed = false;
            for step in 0..80usize {
                if fatal_closed {
                    break;
                }
                match rng.next_u64() % 6 {
                    0 => {
                        // Enqueue a fresh query.
                        let id = outcomes.len();
                        let len = 12 + (rng.next_u64() as usize % 40);
                        let payload: Vec<u8> = (0..len)
                            .map(|i| ((seed as usize).wrapping_add(id).wrapping_add(i)) as u8)
                            .collect();
                        let framed = {
                            let mut v = (len as u16).to_be_bytes().to_vec();
                            v.extend_from_slice(&payload);
                            v
                        };
                        outcomes.push(None);
                        cancelled.push(false);
                        expected.push(Some(payload));
                        core.enqueue(DoqPending {
                            framed_query: framed,
                            waiter: id,
                        });
                    }
                    1 => {
                        // Randomly cancel a pending query.
                        if !outcomes.is_empty() {
                            let id = rng.next_u64() as usize % outcomes.len();
                            if outcomes[id].is_none() {
                                cancelled[id] = true;
                            }
                        }
                        core.drop_cancelled_queued(|&id| {
                            if cancelled[id] {
                                outcomes[id] = Some(Outcome::Cancelled);
                                true
                            } else {
                                false
                            }
                        });
                    }
                    2 => {
                        // Promote queued queries or hit StreamLimit.
                        while core.can_assign_stream() {
                            if (rng.next_u64() % 5) == 1 {
                                if core.stream_limit_is_fatal() {
                                    core.drain_all(|id| {
                                        outcomes[id] = Some(if cancelled[id] {
                                            Outcome::Cancelled
                                        } else {
                                            Outcome::Failed
                                        });
                                    });
                                    fatal_closed = true;
                                }
                                break;
                            }
                            let sid = core.activate_front(0);
                            assert_eq!(sid % 4, 0, "seed={seed}");
                            if let Some(prev) = last_stream_id {
                                assert!(sid > prev, "seed={seed}: stream_id must increase");
                            }
                            last_stream_id = Some(sid);
                            assert!(core.active.len() <= max_in_flight, "seed={seed}");
                        }
                    }
                    3..=4 => {
                        // Deliver a complete, chunked, truncated, too-short, or oversized frame.
                        let sids: Vec<u64> = core.active.keys().copied().collect();
                        if let Some(&sid) = sids.get(step % sids.len().max(1)) {
                            let wid = core.active[&sid].waiter;
                            if cancelled[wid] {
                                let _ = core.remove_active(sid);
                                outcomes[wid] = Some(Outcome::Cancelled);
                                continue;
                            }
                            let mode = rng.next_u64() % 4;
                            let wire = match mode {
                                0 => {
                                    let p = expected[wid].clone().unwrap();
                                    let mut w = (p.len() as u16).to_be_bytes().to_vec();
                                    w.extend_from_slice(&p);
                                    w
                                }
                                1 => {
                                    // Too short (< 12 B DNS header).
                                    let mut w = 5u16.to_be_bytes().to_vec();
                                    w.extend_from_slice(&[0u8; 5]);
                                    w
                                }
                                2 => {
                                    // Truncated before length prefix finishes.
                                    let mut w = 30u16.to_be_bytes().to_vec();
                                    w.extend_from_slice(&[0xaa; 4]);
                                    w
                                }
                                _ => {
                                    // Oversized (> 65537 B total).
                                    vec![0u8; MAX_DNS_FRAMED_PAYLOAD + 3]
                                }
                            };
                            let split =
                                (1 + (rng.next_u64() as usize % wire.len())).min(wire.len());
                            let first_fin = split == wire.len();
                            match core.push_stream_bytes(sid, &wire[..split], first_fin) {
                                Some(DoqRecvStep::Complete(got)) => {
                                    assert_eq!(mode, 0, "seed={seed}");
                                    assert_eq!(Some(got), expected[wid], "seed={seed}");
                                    let _ = core.remove_active(sid);
                                    outcomes[wid] = Some(Outcome::Complete);
                                }
                                Some(DoqRecvStep::Error(err)) => {
                                    let _ = core.remove_active(sid);
                                    outcomes[wid] = Some(Outcome::FrameErr(err));
                                }
                                Some(DoqRecvStep::NeedMore) => {
                                    let step2 =
                                        core.push_stream_bytes(sid, &wire[split..], true).unwrap();
                                    let _ = core.remove_active(sid);
                                    match step2 {
                                        DoqRecvStep::Complete(got) => {
                                            assert_eq!(mode, 0, "seed={seed}");
                                            assert_eq!(Some(got), expected[wid], "seed={seed}");
                                            outcomes[wid] = Some(Outcome::Complete);
                                        }
                                        DoqRecvStep::Error(err) => {
                                            outcomes[wid] = Some(Outcome::FrameErr(err));
                                        }
                                        DoqRecvStep::NeedMore => {
                                            panic!("seed={seed}: fin frame must resolve");
                                        }
                                    }
                                }
                                None => panic!("seed={seed}: missing active stream"),
                            }
                        }
                    }
                    _ => {
                        if !core.active.is_empty() && (rng.next_u64() % 4) == 1 {
                            core.drain_all(|id| {
                                outcomes[id] = Some(if cancelled[id] {
                                    Outcome::Cancelled
                                } else {
                                    Outcome::Failed
                                });
                            });
                            fatal_closed = true;
                        }
                    }
                }
            }

            core.drain_all(|id| {
                outcomes[id] = Some(if cancelled[id] {
                    Outcome::Cancelled
                } else {
                    Outcome::Failed
                });
            });
            assert!(core.is_idle(), "seed={seed}");
            assert!(
                outcomes.iter().all(Option::is_some),
                "seed={seed}: orphaned waiter detected"
            );
        }
    }
}
