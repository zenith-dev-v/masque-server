//! Pure RFC 9250 DoQ stream multiplexing and response framing state machine.

#[cfg(not(kani))]
use std::collections::VecDeque;

#[cfg(not(kani))]
use crate::fxhash::FxHashMap;

pub(crate) const MAX_DNS_FRAMED_PAYLOAD: usize = 65_535;
pub(crate) const MIN_DNS_MESSAGE_BYTES: usize = 12;

/// Stream-level failure produced by `DoqMuxCore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoqFrameError {
    Oversized,
    TooShort,
    Truncated,
    TrailingData,
}

/// Pure RFC 9250 §4.2 / §4.3.3 single-query response boundary decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoqFrameDecision {
    NeedMore,
    Complete(usize),
    Error(DoqFrameError),
}

/// Whether `DoqMuxCore` may accept another query from its bounded channel.
#[inline]
pub(crate) const fn doq_can_enqueue(rx_closed: bool, queued_len: usize, max_queued: usize) -> bool {
    !rx_closed && queued_len < max_queued
}

/// Bounded queue/active accounting model used by Kani proofs.
#[cfg(kani)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DoqQueueBounds {
    pub(crate) queued: usize,
    pub(crate) active: usize,
    pub(crate) max_in_flight: usize,
    pub(crate) max_queued: usize,
    pub(crate) rx_closed: bool,
}

#[cfg(kani)]
impl DoqQueueBounds {
    pub(crate) const fn can_enqueue(self) -> bool {
        doq_can_enqueue(self.rx_closed, self.queued, self.max_queued)
    }

    pub(crate) fn try_enqueue(&mut self) -> bool {
        if !self.can_enqueue() {
            return false;
        }
        self.queued += 1;
        true
    }

    pub(crate) fn drop_cancelled(&mut self, dropped: usize) {
        self.queued = self.queued.saturating_sub(dropped);
    }

    pub(crate) const fn can_activate(self) -> bool {
        self.queued > 0 && self.active < self.max_in_flight
    }

    pub(crate) fn activate_one(&mut self) -> bool {
        if !self.can_activate() {
            return false;
        }
        self.queued -= 1;
        self.active += 1;
        true
    }
}

/// Classify an RFC 9250 single-query response buffer strictly requiring:
/// - 2-byte length prefix in `12..=65535`,
/// - exact payload length matching the declared prefix (no trailing bytes or
///   concatenated responses), and
/// - stream FIN before returning `Complete`.
#[inline]
pub(crate) const fn doq_classify_frame(
    buf_len: usize,
    declared_len: Option<u16>,
    fin: bool,
) -> DoqFrameDecision {
    if buf_len > 2 + MAX_DNS_FRAMED_PAYLOAD {
        return DoqFrameDecision::Error(DoqFrameError::Oversized);
    }
    if let Some(declared) = declared_len {
        let expected = declared as usize;
        if expected < MIN_DNS_MESSAGE_BYTES {
            return DoqFrameDecision::Error(DoqFrameError::TooShort);
        }
        let frame_len = 2 + expected;
        if buf_len > frame_len {
            return DoqFrameDecision::Error(DoqFrameError::TrailingData);
        }
        if buf_len == frame_len {
            return if fin {
                DoqFrameDecision::Complete(expected)
            } else {
                DoqFrameDecision::NeedMore
            };
        }
        return if fin {
            DoqFrameDecision::Error(DoqFrameError::Truncated)
        } else {
            DoqFrameDecision::NeedMore
        };
    }
    if fin {
        DoqFrameDecision::Error(DoqFrameError::Truncated)
    } else {
        DoqFrameDecision::NeedMore
    }
}

/// Outcome of appending received bytes to a single active DoQ stream.
#[cfg(not(kani))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DoqRecvStep {
    NeedMore,
    Complete(Vec<u8>),
    Error(DoqFrameError),
}

#[cfg(not(kani))]
#[derive(Debug)]
pub(crate) struct DoqPending<W> {
    pub(crate) framed_query: Vec<u8>,
    pub(crate) waiter: W,
}

#[cfg(not(kani))]
pub(crate) struct DoqActive<W> {
    pub(crate) framed_query: Vec<u8>,
    pub(crate) written: usize,
    pub(crate) resp_buf: Vec<u8>,
    pub(crate) waiter: W,
}

/// Pure multiplexing core shared between `run_doq_connection` and Sans-IO DST.
#[cfg(not(kani))]
pub(crate) struct DoqMuxCore<W> {
    next_stream_id: u64,
    max_in_flight: usize,
    max_queued: usize,
    pub(crate) queued: VecDeque<DoqPending<W>>,
    pub(crate) active: FxHashMap<u64, DoqActive<W>>,
    pub(crate) rx_closed: bool,
}

#[cfg(not(kani))]
impl<W> DoqMuxCore<W> {
    pub(crate) fn new(max_in_flight: usize) -> Self {
        Self {
            next_stream_id: 0,
            max_in_flight,
            max_queued: max_in_flight,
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
    pub(crate) fn can_enqueue(&self) -> bool {
        doq_can_enqueue(self.rx_closed, self.queued.len(), self.max_queued)
    }

    #[inline]
    pub(crate) fn try_enqueue(&mut self, query: DoqPending<W>) -> Result<(), DoqPending<W>> {
        if !self.can_enqueue() {
            return Err(query);
        }
        self.queued.push_back(query);
        Ok(())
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

    /// Append bytes from a readable QUIC stream and validate the RFC 9250
    /// 2-byte length prefix (`12..=65535`), exact single-message boundary, and
    /// stream FIN.
    pub(crate) fn push_stream_bytes(
        &mut self,
        stream_id: u64,
        chunk: &[u8],
        fin: bool,
    ) -> Option<DoqRecvStep> {
        let state = self.active.get_mut(&stream_id)?;
        let new_len = state.resp_buf.len().saturating_add(chunk.len());
        if new_len > 2 + MAX_DNS_FRAMED_PAYLOAD {
            return Some(DoqRecvStep::Error(DoqFrameError::Oversized));
        }
        let declared_len = if new_len >= 2 {
            let b0 = if !state.resp_buf.is_empty() {
                state.resp_buf[0]
            } else {
                chunk[0]
            };
            let b1 = if state.resp_buf.len() >= 2 {
                state.resp_buf[1]
            } else {
                chunk[1 - state.resp_buf.len()]
            };
            Some(u16::from_be_bytes([b0, b1]))
        } else {
            None
        };
        if let Some(declared) = declared_len
            && usize::from(declared) >= MIN_DNS_MESSAGE_BYTES
            && new_len > 2 + usize::from(declared)
        {
            return Some(DoqRecvStep::Error(DoqFrameError::TrailingData));
        }
        state.resp_buf.extend_from_slice(chunk);
        match doq_classify_frame(state.resp_buf.len(), declared_len, fin) {
            DoqFrameDecision::NeedMore => Some(DoqRecvStep::NeedMore),
            DoqFrameDecision::Complete(expected_len) => Some(DoqRecvStep::Complete(
                state.resp_buf[2..2 + expected_len].to_vec(),
            )),
            DoqFrameDecision::Error(err) => Some(DoqRecvStep::Error(err)),
        }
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

#[cfg(all(test, not(kani)))]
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
                        // Enqueue a fresh query while respecting the bounded queue cap.
                        if !core.can_enqueue() {
                            assert_eq!(core.queued.len(), max_in_flight, "seed={seed}");
                            continue;
                        }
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
                        assert!(
                            core.try_enqueue(DoqPending {
                                framed_query: framed,
                                waiter: id,
                            })
                            .is_ok(),
                            "seed={seed}"
                        );
                        assert!(core.queued.len() <= max_in_flight, "seed={seed}");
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
                        // Deliver a complete, chunked, delayed-FIN, trailing,
                        // multi-response, truncated, too-short, or oversized frame.
                        let sids: Vec<u64> = core.active.keys().copied().collect();
                        if let Some(&sid) = sids.get(step % sids.len().max(1)) {
                            let wid = core.active[&sid].waiter;
                            if cancelled[wid] {
                                let _ = core.remove_active(sid);
                                outcomes[wid] = Some(Outcome::Cancelled);
                                continue;
                            }
                            let mode = rng.next_u64() % 6;
                            let wire = match mode {
                                0 | 4 => {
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
                                    // Truncated before declared length finishes.
                                    let mut w = 30u16.to_be_bytes().to_vec();
                                    w.extend_from_slice(&[0xaa; 4]);
                                    w
                                }
                                3 => {
                                    // Oversized (> 65537 B total).
                                    vec![0u8; MAX_DNS_FRAMED_PAYLOAD + 3]
                                }
                                _ => {
                                    // Two concatenated responses (RFC 9250 §4.3.3 violation).
                                    let p = expected[wid].clone().unwrap();
                                    let mut w = (p.len() as u16).to_be_bytes().to_vec();
                                    w.extend_from_slice(&p);
                                    w.extend_from_slice(&(p.len() as u16).to_be_bytes());
                                    w.extend_from_slice(&p);
                                    w
                                }
                            };
                            let split =
                                (1 + (rng.next_u64() as usize % wire.len())).min(wire.len());
                            let first_fin = mode != 4 && split == wire.len();
                            match core.push_stream_bytes(sid, &wire[..split], first_fin) {
                                Some(DoqRecvStep::Complete(got)) => {
                                    assert_eq!(mode, 0, "seed={seed}");
                                    assert_eq!(Some(got), expected[wid], "seed={seed}");
                                    let _ = core.remove_active(sid);
                                    outcomes[wid] = Some(Outcome::Complete);
                                }
                                Some(DoqRecvStep::Error(err)) => {
                                    if mode == 5 {
                                        assert_eq!(err, DoqFrameError::TrailingData, "seed={seed}");
                                    }
                                    let _ = core.remove_active(sid);
                                    outcomes[wid] = Some(Outcome::FrameErr(err));
                                }
                                Some(DoqRecvStep::NeedMore) => {
                                    let second_fin = mode != 4;
                                    let step2 = core
                                        .push_stream_bytes(sid, &wire[split..], second_fin)
                                        .unwrap();
                                    let final_step = if mode == 4 {
                                        assert_eq!(step2, DoqRecvStep::NeedMore, "seed={seed}");
                                        core.push_stream_bytes(sid, &[], true).unwrap()
                                    } else {
                                        step2
                                    };
                                    let _ = core.remove_active(sid);
                                    match final_step {
                                        DoqRecvStep::Complete(got) => {
                                            assert!(mode == 0 || mode == 4, "seed={seed}");
                                            assert_eq!(Some(got), expected[wid], "seed={seed}");
                                            outcomes[wid] = Some(Outcome::Complete);
                                        }
                                        DoqRecvStep::Error(err) => {
                                            if mode == 5 {
                                                assert_eq!(
                                                    err,
                                                    DoqFrameError::TrailingData,
                                                    "seed={seed}"
                                                );
                                            }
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

    #[test]
    fn dst_doq_handshake_cancellation_and_response_boundaries_64_seeds() {
        for seed in 0..64u64 {
            let mut rng = SplitMix64(seed.wrapping_add(0x9250_4330));
            let cap = 1 + (rng.next_u64() as usize % 8);
            let mut core: DoqMuxCore<usize> = DoqMuxCore::new(cap);
            let mut cancelled: Vec<bool> = Vec::new();
            let mut resolved: Vec<bool> = Vec::new();

            // Phase 1: Stalled pre-handshake queue with continuous enqueue/cancel churn.
            for _ in 0..120 {
                core.drop_cancelled_queued(|&id| {
                    if cancelled[id] {
                        resolved[id] = true;
                        true
                    } else {
                        false
                    }
                });
                assert!(core.queued.len() <= cap, "seed={seed}");
                assert_eq!(core.can_enqueue(), core.queued.len() < cap, "seed={seed}");

                if (rng.next_u64() & 1) == 0 && !cancelled.is_empty() {
                    let victim = rng.next_u64() as usize % cancelled.len();
                    cancelled[victim] = true;
                }
                let id = resolved.len();
                let res = core.try_enqueue(DoqPending {
                    framed_query: vec![0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    waiter: id,
                });
                if core.queued.len() == cap && res.is_err() {
                    // Backpressure rejected enqueue when full.
                } else {
                    assert!(res.is_ok(), "seed={seed}");
                    cancelled.push(false);
                    resolved.push(false);
                }
                assert!(core.queued.len() <= cap, "seed={seed}");
            }
            core.drain_all(|id| resolved[id] = true);
            assert!(core.is_idle(), "seed={seed}");
            assert!(resolved.iter().all(|&done| done), "seed={seed}");

            // Phase 2: Exact RFC 9250 §4.3.3 single-response boundary matrix.
            let payload_len = 12 + (rng.next_u64() as usize % 32);
            let payload: Vec<u8> = (0..payload_len)
                .map(|i| ((seed as usize).wrapping_add(i)) as u8)
                .collect();
            let mut single = (payload_len as u16).to_be_bytes().to_vec();
            single.extend_from_slice(&payload);

            // (a) Two concatenated responses rejected with TrailingData.
            core.try_enqueue(DoqPending {
                framed_query: vec![],
                waiter: 0,
            })
            .unwrap();
            let sid = core.activate_front(0);
            let mut double = single.clone();
            double.extend_from_slice(&single);
            assert_eq!(
                core.push_stream_bytes(sid, &double, true),
                Some(DoqRecvStep::Error(DoqFrameError::TrailingData)),
                "seed={seed}"
            );
            core.remove_active(sid);

            // (b) Exact frame with fin=false waits, then empty delayed FIN succeeds.
            core.try_enqueue(DoqPending {
                framed_query: vec![],
                waiter: 1,
            })
            .unwrap();
            let sid = core.activate_front(0);
            assert_eq!(
                core.push_stream_bytes(sid, &single, false),
                Some(DoqRecvStep::NeedMore),
                "seed={seed}"
            );
            assert_eq!(
                core.push_stream_bytes(sid, &[], true),
                Some(DoqRecvStep::Complete(payload.clone())),
                "seed={seed}"
            );
            core.remove_active(sid);

            // (c) Exact frame with fin=false followed by 1+ trailing bytes rejected.
            core.try_enqueue(DoqPending {
                framed_query: vec![],
                waiter: 2,
            })
            .unwrap();
            let sid = core.activate_front(0);
            assert_eq!(
                core.push_stream_bytes(sid, &single, false),
                Some(DoqRecvStep::NeedMore),
                "seed={seed}"
            );
            let extra_fin = (rng.next_u64() & 1) == 1;
            assert_eq!(
                core.push_stream_bytes(sid, &[0x42], extra_fin),
                Some(DoqRecvStep::Error(DoqFrameError::TrailingData)),
                "seed={seed}"
            );
            core.remove_active(sid);

            // (d) Premature FIN at 0, 1, 2, and frame_len - 1 bytes rejected as Truncated.
            for cut in [0usize, 1, 2, single.len() - 1] {
                core.try_enqueue(DoqPending {
                    framed_query: vec![],
                    waiter: 3 + cut,
                })
                .unwrap();
                let sid = core.activate_front(0);
                assert_eq!(
                    core.push_stream_bytes(sid, &single[..cut], true),
                    Some(DoqRecvStep::Error(DoqFrameError::Truncated)),
                    "seed={seed} cut={cut}"
                );
                core.remove_active(sid);
            }
            assert!(core.is_idle(), "seed={seed}");
        }
    }
}
