//! Kani compiles the same private modules used by the server.

#[allow(dead_code)]
#[path = "../../../src/account/rules.rs"]
mod account_rules;

#[path = "../../../src/policy/intervals.rs"]
mod intervals;
#[allow(dead_code)]
#[path = "../../../src/tunnel/ip_mtu.rs"]
mod ip_mtu;
#[allow(dead_code)]
#[path = "../../../src/tunnel/udp_bind/state.rs"]
mod udp_bind_state;

macro_rules! interval_proof {
    ($name:ident, $address:ty) => {
        #[kani::proof]
        #[kani::unwind(6)]
        fn $name() {
            let (a, b, c, d, x): ($address, $address, $address, $address, $address) = kani::any();
            kani::assume(a <= b && c <= d);
            let left = [(a, b)];
            let right = [(c, d)];
            let in_left = a <= x && x <= b;
            let in_right = c <= x && x <= d;
            let union = intervals::union_intervals(&left, &right);
            let common = intervals::intersect_intervals(&left, &right);
            assert_eq!(intervals::contains_interval(x, &union), in_left || in_right);
            assert_eq!(
                intervals::contains_interval(x, &common),
                in_left && in_right
            );
        }
    };
}
interval_proof!(ipv4_intervals, u32);
// The cell proof avoids bit-blasting the standard library sorter for IPv6.
// Ordering of input cells is a precondition here.
#[kani::proof]
#[kani::unwind(4)]
fn ipv6_intervals() {
    let (a, b, c, d, x): (u128, u128, u128, u128, u128) = kani::any();
    kani::assume(a <= b && a <= c && c <= d);
    let merged = intervals::merged_end(b, (c, d));
    let found = if let Some(end) = merged {
        intervals::contains_interval(x, &[(a, end)])
    } else {
        intervals::contains_interval(x, &[(a, b), (c, d)])
    };
    assert_eq!(found, (a <= x && x <= b) || (c <= x && x <= d));
}

#[path = "../../../src/net/target_udp/plan.rs"]
mod batch;
#[path = "../../../src/tunnel/budget.rs"]
mod budget;

#[kani::proof]
fn reservation_and_release() {
    let (used, amount, limit) = kani::any::<(usize, usize, usize)>();
    let result = budget::reserve(used, amount, limit);
    assert_eq!(result.is_some(), used <= limit && amount <= limit - used);
    if let Some(next) = result {
        assert_eq!(next - amount, used);
        assert!(next <= limit);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn batch_groups_cover_reported_prefix() {
    use batch::TARGET_BATCH_SIZE;
    let sizes: [u16; TARGET_BATCH_SIZE] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= TARGET_BATCH_SIZE);
    let enable_gso = kani::any();
    let (groups, count) = batch::plan_send(n, |i| usize::from(sizes[i]), enable_gso);
    let mut covered = 0;
    let reported: usize = kani::any();
    kani::assume(reported <= count);
    let probe: usize = kani::any();
    kani::assume(probe < TARGET_BATCH_SIZE);
    for group in &groups[..count] {
        assert_eq!(group.first, covered);
        assert!(group.segments > 0);
        if group.segments > 1 {
            assert!(enable_gso);
            assert!(group.segment_size >= 512);
            let tail = group.first + group.segments - 1;
            if (group.first..tail).contains(&probe) {
                assert_eq!(usize::from(sizes[probe]), group.segment_size);
            }
            let tail_len = usize::from(sizes[tail]);
            assert!(tail_len > 0 && tail_len <= group.segment_size);
            let total = (group.segments - 1) * group.segment_size + tail_len;
            assert!(total <= 65_507);
        }
        covered += group.segments;
    }
    assert_eq!(covered, n);
    // Model a successful prefix, EMSGSIZE or WouldBlock. A plain retry
    // may itself accept a prefix or return an error. No physical syscall
    // is executed by the verifier.
    let outcome: u8 = kani::any();
    let fallback: usize = kani::any();
    kani::assume(fallback <= n);
    let retry_result = if kani::any() { Ok(fallback) } else { Err(2u8) };
    let syscall = match outcome {
        0 => Ok(reported),
        1 => Err(1u8),
        _ => Err(2u8),
    };
    let mut retried = false;
    let result = batch::sent_datagrams(
        &groups[..count],
        syscall,
        |code| *code == 1,
        || {
            retried = true;
            retry_result
        },
    );
    assert_eq!(retried, outcome == 1);
    let expected = match outcome {
        0 if reported == count => Ok(n),
        0 => Ok(groups[reported].first),
        1 => retry_result,
        _ => Err(2),
    };
    assert_eq!(result, expected);
    let (len, max, truncated): (u16, u16, bool) = kani::any();
    assert_eq!(
        batch::deliverable(len.into(), max.into(), truncated),
        !truncated && len <= max
    );
}

#[path = "../../../src/address_pool/cursor.rs"]
mod cursor;

#[kani::proof]
fn ipv6_pool_cursor() {
    let (candidate, last): (u128, u128) = kani::any();
    kani::assume(candidate >= 2 && last >= 2);
    let (host, next) = cursor::next_v6(candidate, last);
    assert!((2..=last).contains(&host));
    assert!((2..=last).contains(&next));
    assert_eq!(host, if candidate > last { 2 } else { candidate });
    assert_eq!(next == 2, host == last);
    if host < last {
        assert_eq!(next - host, 1);
    }
}

#[allow(dead_code)]
#[path = "../../../src/net/quic_uring/state.rs"]
mod uring_state;

#[kani::proof]
fn uring_user_data_roundtrip_and_disjoint() {
    use uring_state::*;

    let tags = [
        TAG_QUIC_RECV,
        TAG_QUIC_SEND,
        TAG_TARGET_SEND,
        TAG_WAKE_POLL,
        TAG_QUIC_WRITABLE,
        TAG_CANCEL,
        TAG_TARGET_RECV,
    ];
    for i in 0..tags.len() {
        assert_ne!(tags[i], 0);
        assert_eq!(tags[i] & !TAG_MASK, 0);
        for j in (i + 1)..tags.len() {
            assert_ne!(tags[i], tags[j]);
        }
    }

    let send_tag = if kani::any() {
        TAG_QUIC_SEND
    } else {
        TAG_TARGET_SEND
    };
    let slot_id: u16 = kani::any();
    let encoded_slot = encode_slot_user_data(send_tag, slot_id);
    assert_eq!(decode_slot_user_data(encoded_slot), (send_tag, slot_id));
    assert!(decode_target_recv_user_data(encoded_slot).is_none());

    let (slot1, slot2, gen1, gen2): (u32, u32, u32, u32) = kani::any();
    kani::assume(gen1 <= TARGET_RECV_GEN_MASK && gen2 <= TARGET_RECV_GEN_MASK);
    let t1 = TargetRecvToken {
        slot_id: slot1,
        generation: gen1,
    };
    let t2 = TargetRecvToken {
        slot_id: slot2,
        generation: gen2,
    };
    let ud1 = encode_target_recv_user_data(t1);
    let ud2 = encode_target_recv_user_data(t2);
    assert_eq!(ud1 & TAG_MASK, TAG_TARGET_RECV);
    assert_eq!(decode_target_recv_user_data(ud1), Some(t1));
    assert_eq!(decode_target_recv_user_data(ud2), Some(t2));
    assert_eq!(ud1 == ud2, t1 == t2);
}

#[kani::proof]
fn uring_buf_ring_layout_and_indexing() {
    use uring_state::{
        buf_ring_layout, buf_ring_recycle_index, buf_ring_slot_range, quic_recv_ring_params,
        target_recv_slot_stride,
    };

    let ring_idx: usize = kani::any();
    kani::assume(ring_idx < 3);
    let ring_entries = [64u16, 128, 512][ring_idx];

    let stride_idx: usize = kani::any();
    kani::assume(stride_idx < 4);
    let slot_stride = [64usize, 1472, 2304, 65_792][stride_idx];

    let page_exp: u8 = kani::any();
    kani::assume(page_exp <= 4);
    let page_size = 4096usize << page_exp;
    let entry_size = 16usize;

    let layout = buf_ring_layout(ring_entries, slot_stride, page_size, entry_size)
        .expect("bounded parameters cannot overflow");
    assert_eq!(layout.total_bytes, usize::from(ring_entries) * slot_stride);
    assert_eq!(layout.ring_mmap_len & (page_size - 1), 0);
    assert!(layout.ring_mmap_len >= usize::from(ring_entries) * entry_size);
    assert!(layout.ring_mmap_len < usize::from(ring_entries) * entry_size + page_size);

    let (bid1, bid2, oob): (u16, u16, u16) = kani::any();
    kani::assume(bid1 < bid2 && bid2 < ring_entries && oob >= ring_entries);
    let (s1, e1) = buf_ring_slot_range(ring_entries, slot_stride, bid1).expect("bid1 in bounds");
    let (s2, e2) = buf_ring_slot_range(ring_entries, slot_stride, bid2).expect("bid2 in bounds");
    assert_eq!(e1 - s1, slot_stride);
    assert_eq!(e2 - s2, slot_stride);
    assert!(e1 <= s2);
    assert!(e2 <= layout.total_bytes);
    assert!(buf_ring_slot_range(ring_entries, slot_stride, oob).is_none());

    let tail: u16 = kani::any();
    let (ring_idx, next_tail) = buf_ring_recycle_index(ring_entries, tail);
    assert!(ring_idx < usize::from(ring_entries));
    assert_eq!(next_tail, tail.wrapping_add(1));

    let max_dgram: usize = kani::any();
    let udp_gro: bool = kani::any();
    let (q_entries, q_stride) = quic_recv_ring_params(max_dgram, udp_gro, 160, 65_535);
    assert!(q_entries.is_power_of_two());
    assert_eq!(q_stride & 63, 0);
    assert!(q_stride >= 160 + if udp_gro { 65_535 } else { 2048 });

    let (t_max, t_stride) = target_recv_slot_stride(max_dgram, 65_535);
    assert!((1..=65_535).contains(&t_max));
    assert_eq!(t_stride & 63, 0);
    assert!(t_stride >= 16 + t_max + 1);
}

#[kani::proof]
#[kani::unwind(5)]
fn uring_send_pool_slot_conservation() {
    use uring_state::SendPoolBookkeeping;

    const CAP: usize = 2;
    let mut pool = SendPoolBookkeeping::new(CAP);
    let mut retry_scratch = [0u16; CAP];
    let mut staged_count = 0usize;
    let mut saw_active_replace = false;
    let mut saw_short_drain = false;
    let mut saw_double_flight_rejected = false;
    let mut saw_clean_drain = false;
    pool.check_invariants();

    for _step in 0..4 {
        let op: u8 = kani::any();
        kani::assume(op < 6);
        match op {
            0 => {
                if let Some(id) = pool.acquire_staged() {
                    assert!(usize::from(id) < CAP);
                    assert!(!pool.is_in_flight(id));
                    staged_count += 1;
                    if let Some(old) = pool.replace_active(Some(id)) {
                        saw_active_replace = true;
                        staged_count -= 1;
                        if kani::any() {
                            pool.submit_staged(old);
                        } else {
                            pool.release_staged(old);
                        }
                    }
                }
            }
            1 => {
                if let Some(prev) = pool.take_active() {
                    assert!(usize::from(prev) < CAP);
                    staged_count -= 1;
                    if kani::any() {
                        pool.release_staged(prev);
                    } else {
                        pool.submit_staged(prev);
                    }
                }
            }
            2 => {
                let probe_id: u16 = kani::any();
                kani::assume(probe_id <= CAP as u16);
                let was_in_flight = pool.is_in_flight(probe_id);
                assert_eq!(pool.complete_in_flight(probe_id), was_in_flight);
                if !was_in_flight {
                    saw_double_flight_rejected = true;
                }
            }
            3 => {
                let probe_id: u16 = kani::any();
                kani::assume(probe_id <= CAP as u16);
                let was_in_flight = pool.is_in_flight(probe_id);
                assert_eq!(pool.defer_would_block(probe_id), was_in_flight);
                if !was_in_flight {
                    saw_double_flight_rejected = true;
                }
            }
            4 => {
                let pending = pool.pending_retry_count();
                let limit = if pending > 1 && kani::any() {
                    1
                } else if kani::any() {
                    0
                } else {
                    CAP
                };
                if pending > limit {
                    saw_short_drain = true;
                }
                let count = pool.drain_pending_retries_into(&mut retry_scratch[..limit]);
                assert!(count <= limit);
                for i in 0..CAP {
                    if i < count {
                        let id = retry_scratch[i];
                        assert!(usize::from(id) < CAP);
                        if kani::any() {
                            pool.release_pending_retry(id);
                        } else {
                            pool.resubmit_pending_retry(id);
                        }
                    }
                }
            }
            _ => {
                if let Some(id) = pool.acquire_staged() {
                    pool.submit_staged(id);
                }
            }
        }
        pool.check_invariants();
        assert_eq!(pool.free_len() + staged_count + pool.in_flight_count(), CAP);
        assert_eq!(
            pool.in_flight_count(),
            pool.kernel_in_flight_count() + pool.pending_retry_count()
        );
    }

    if let Some(active) = pool.take_active() {
        pool.release_staged(active);
        staged_count -= 1;
    }
    let count = pool.drain_pending_retries_into(&mut retry_scratch);
    for i in 0..CAP {
        if i < count {
            pool.release_pending_retry(retry_scratch[i]);
        }
    }
    for id in 0..CAP as u16 {
        let _ = pool.complete_in_flight(id);
    }
    pool.check_invariants();
    if staged_count == 0 && pool.free_len() == CAP && !pool.has_busy_slots() {
        saw_clean_drain = true;
    }
    assert!(saw_clean_drain);
    kani::cover!(saw_active_replace, "replaced active staged slot");
    kani::cover!(saw_short_drain, "short-slice retry drain preserved tail");
    kani::cover!(
        saw_double_flight_rejected,
        "rejected invalid/duplicate completion or defer"
    );
}

#[kani::proof]
fn uring_target_recv_generation_and_lifecycle() {
    use uring_state::{
        TargetCancelAction, TargetCqeAction, TargetCqeKind, TargetRecvPolicy, TargetRecvSlotState,
        decode_target_recv_user_data, encode_target_recv_user_data,
    };

    let mut slot = TargetRecvSlotState::empty();
    let mut sibling = TargetRecvSlotState::empty();
    let t0 = slot.activate(0);
    let t1 = sibling.activate(1);
    let ud0 = encode_target_recv_user_data(t0);
    assert_eq!(decode_target_recv_user_data(ud0), Some(t0));
    slot.check_invariants();
    sibling.check_invariants();

    // Phase 1: exercise CQE/cancel/defer/discard/rollback/rearm transitions on
    // slot 0 while sibling stays untouched.
    let branch: u8 = kani::any();
    kani::assume(branch < 4);
    match branch {
        0 => {
            let more: bool = kani::any();
            let policy_code: u8 = kani::any();
            kani::assume(policy_code < 3);
            let policy = match policy_code {
                0 => TargetRecvPolicy::Deliver,
                1 => TargetRecvPolicy::Defer,
                _ => TargetRecvPolicy::Discard,
            };
            let kind_code: u8 = kani::any();
            kani::assume(kind_code < 3);
            let kind = match kind_code {
                0 => TargetCqeKind::Normal,
                1 => TargetCqeKind::Canceled,
                _ => TargetCqeKind::FatalError,
            };
            let action = slot.on_cqe(t0, more, kind, policy);
            if matches!(policy, TargetRecvPolicy::Discard) {
                assert!(!matches!(
                    action,
                    TargetCqeAction::Defer
                        | TargetCqeAction::Deliver
                        | TargetCqeAction::DeliverAndRearm(_)
                        | TargetCqeAction::DeliverFatalAndReleased
                        | TargetCqeAction::DeliverFatalAndCancel(_)
                        | TargetCqeAction::DeliverFatalKeepWaiting
                ));
            }
            if let TargetCqeAction::DeliverAndRearm(tok) = action {
                if kani::any() {
                    assert_eq!(slot.try_rearm(tok), Some(ud0));
                    if kani::any() {
                        // SQE push rollback leaves the slot unarmed so release
                        // does not stall waiting for a phantom CQE.
                        slot.rollback_arm(tok);
                        assert!(!slot.is_armed());
                    }
                } else {
                    assert_eq!(slot.request_cancel(tok), TargetCancelAction::Released);
                }
            } else if let TargetCqeAction::DiscardAndCancel(_)
            | TargetCqeAction::DeliverFatalAndCancel(_) = action
            {
                if kani::any() {
                    slot.rollback_cancel(t0);
                    assert_eq!(
                        slot.request_cancel(t0),
                        TargetCancelAction::SubmitCancel(ud0)
                    );
                }
            }
        }
        1 => {
            assert_eq!(
                slot.request_cancel(t0),
                TargetCancelAction::SubmitCancel(ud0)
            );
            if kani::any() {
                slot.rollback_cancel(t0);
                assert_eq!(
                    slot.request_cancel(t0),
                    TargetCancelAction::SubmitCancel(ud0)
                );
            }
            let more: bool = kani::any();
            let _ = slot.on_cqe(t0, more, TargetCqeKind::Canceled, TargetRecvPolicy::Deliver);
        }
        2 => {
            assert_eq!(
                slot.on_cqe(t0, false, TargetCqeKind::Normal, TargetRecvPolicy::Defer),
                TargetCqeAction::Defer
            );
            assert_eq!(
                slot.request_cancel(t0),
                TargetCancelAction::SubmitCancel(ud0)
            );
            assert_eq!(
                slot.on_cqe(t0, false, TargetCqeKind::Normal, TargetRecvPolicy::Deliver),
                TargetCqeAction::Released
            );
        }
        _ => {
            slot.rollback_arm(t0);
            assert!(!slot.is_armed());
            assert_eq!(slot.request_cancel(t0), TargetCancelAction::Released);
        }
    }
    assert!(sibling.is_active_token(t1.generation));
    slot.check_invariants();
    sibling.check_invariants();

    // Phase 2: ensure slot 0 releases cleanly, reuse it at a new generation,
    // and verify stale-generation ABA attacks cannot cancel, alter, or disarm it.
    if slot.is_active_token(t0.generation) {
        let _ = slot.request_cancel(t0);
        if slot.is_active_token(t0.generation) {
            if slot.is_armed() {
                assert_eq!(
                    slot.on_cqe(
                        t0,
                        false,
                        TargetCqeKind::Canceled,
                        TargetRecvPolicy::Deliver
                    ),
                    TargetCqeAction::Released
                );
            } else {
                assert_eq!(slot.request_cancel(t0), TargetCancelAction::Released);
            }
        }
    }
    assert!(!slot.is_active_token(t0.generation));
    slot.check_invariants();

    let t0_reused = slot.activate(0);
    assert_eq!(t0_reused.slot_id, t0.slot_id);
    assert_ne!(t0_reused.generation, t0.generation);
    assert!(slot.is_active_token(t0_reused.generation));

    assert_eq!(slot.request_cancel(t0), TargetCancelAction::Ignore);
    let stale_more: bool = kani::any();
    let stale_policy_code: u8 = kani::any();
    kani::assume(stale_policy_code < 3);
    let stale_policy = match stale_policy_code {
        0 => TargetRecvPolicy::Deliver,
        1 => TargetRecvPolicy::Defer,
        _ => TargetRecvPolicy::Discard,
    };
    let stale_kind_code: u8 = kani::any();
    kani::assume(stale_kind_code < 3);
    let stale_kind = match stale_kind_code {
        0 => TargetCqeKind::Normal,
        1 => TargetCqeKind::Canceled,
        _ => TargetCqeKind::FatalError,
    };
    assert_eq!(
        slot.on_cqe(t0, stale_more, stale_kind, stale_policy),
        TargetCqeAction::IgnoreStale
    );
    assert!(slot.try_rearm(t0).is_none());
    slot.rollback_arm(t0);
    slot.rollback_cancel(t0);
    slot.on_drop_cqe(t0.generation, false);

    assert!(slot.is_armed());
    assert!(slot.is_active_token(t0_reused.generation));
    assert!(sibling.is_active_token(t1.generation));
    slot.check_invariants();
    sibling.check_invariants();
}

#[kani::proof]
fn uring_teardown_retains_kernel_owned_storage() {
    use uring_state::{RingRequests, TargetCancelAction, TargetRecvSlotState};

    let mut target = TargetRecvSlotState::empty();
    let token = target.activate(0);
    assert!(matches!(
        target.request_cancel(token),
        TargetCancelAction::SubmitCancel(_)
    ));

    // A cancel acknowledgement or deadline does not retire the original
    // operation. A nonterminal or stale original CQE also leaves it armed.
    let original_cqe_observed: bool = kani::any();
    let current_generation: bool = kani::any();
    let more: bool = kani::any();
    if original_cqe_observed {
        let generation = if current_generation {
            token.generation
        } else {
            0
        };
        target.on_drop_cqe(generation, more);
    }
    let target_retired = original_cqe_observed && current_generation && !more;
    assert_eq!(target.is_armed(), !target_retired);

    // All other outstanding requests and both unregister results vary
    // independently, so each can prevent reclaim even when the rest succeed.
    let recv_armed: bool = kani::any();
    let wake_armed: bool = kani::any();
    let writable_armed: bool = kani::any();
    let quic_sends: usize = kani::any();
    let target_sends: usize = kani::any();
    let requests = RingRequests {
        recv_armed,
        wake_armed,
        writable_armed,
        quic_sends,
        target_sends,
        target_recvs_armed: target.is_armed(),
    };
    let unregistered: (bool, bool) = kani::any();
    let all_retired = [
        recv_armed,
        wake_armed,
        writable_armed,
        quic_sends != 0,
        target_sends != 0,
        !target_retired,
    ] == [false; 6];
    assert_eq!(requests.all_retired(), all_retired);
    let fixed_files_registered: bool = kani::any();
    let can_unregister_files = requests.can_unregister_fixed_files(fixed_files_registered);
    assert_eq!(can_unregister_files, fixed_files_registered && all_retired);
    kani::cover!(
        can_unregister_files && unregistered == (false, false),
        "retired requests permit fixed-file cleanup before buffer unregistration"
    );
    kani::cover!(
        fixed_files_registered && !can_unregister_files,
        "outstanding requests prevent fixed-file cleanup even with a registration"
    );

    let can_reclaim = requests.can_reclaim_storage(unregistered.0, unregistered.1);
    assert_eq!(can_reclaim, all_retired && unregistered == (true, true));
    kani::cover!(
        can_reclaim,
        "all requests have retired and both buffer groups are gone"
    );
    kani::cover!(!can_reclaim, "kernel ownership is still possible");
}

#[path = "../../../src/tun/write.rs"]
mod tun_write;
#[allow(dead_code)]
#[path = "../../../src/server/http2/udp/stage.rs"]
mod udp_stage;

#[kani::proof]
#[kani::unwind(5)]
fn tun_batch_consumed_once() {
    use std::io::ErrorKind;
    use tun_write::*;
    let (count, bytes, blocked, failure): (usize, usize, bool, bool) = kani::any();
    kani::assume(count <= 64);
    let mut used = count;
    let mut called = false;
    let outcome = write_once(&mut used, |n| {
        assert_eq!(count, n);
        called = true;
        classify_nonblocking_write_result(if failure {
            Err(ErrorKind::BrokenPipe.into())
        } else if blocked {
            Err(ErrorKind::WouldBlock.into())
        } else {
            Ok(bytes)
        })
    });
    assert_eq!(called, count != 0);
    assert_eq!(used, 0);
    assert_eq!(
        write_once(&mut used, |_| unreachable!()).unwrap(),
        TunWriteOutcome::Written(0)
    );
    if count == 0 {
        assert_eq!(outcome.unwrap(), TunWriteOutcome::Written(0));
    } else if failure {
        assert_eq!(outcome.unwrap_err().kind(), ErrorKind::BrokenPipe);
    } else if blocked {
        assert_eq!(outcome.unwrap(), TunWriteOutcome::Backpressured(0));
    } else {
        assert_eq!(outcome.unwrap(), TunWriteOutcome::Written(bytes));
    }
    let partial = finish_nonblocking_write_batch(bytes, blocked);
    assert_eq!(partial.written_bytes(), bytes);
    assert_eq!(
        matches!(partial, TunWriteOutcome::Backpressured(_)),
        blocked
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn udp_stage_retention() {
    use udp_stage::*;
    let capacity: usize = kani::any();
    kani::assume((1..=8192).contains(&capacity));
    let mut stage = Vec::with_capacity(capacity);

    let chunks: [[u8; 4]; 2] = [kani::any(), kani::any()];
    let chunk_idx: usize = kani::any();
    kani::assume(chunk_idx < chunks.len());
    let base: usize = kani::any();
    let context_len: usize = kani::any();
    let udp_len: usize = kani::any();
    kani::assume(base <= 4 && context_len <= 4 && udp_len <= 4);
    kani::assume(base + context_len + udp_len <= 4);
    let end = base + context_len + udp_len;
    let payload_slice = &chunks[chunk_idx][base..end];
    let expected = &chunks[chunk_idx][base + context_len..end];

    let borrowed: bool = kani::any();
    let staged = if borrowed {
        StagedDatagram::from_cow(
            chunk_idx,
            &chunks[chunk_idx],
            std::borrow::Cow::Borrowed(payload_slice),
            context_len,
            udp_len,
        )
    } else {
        StagedDatagram::from_cow(
            chunk_idx,
            &chunks[chunk_idx],
            std::borrow::Cow::Owned(payload_slice.to_vec()),
            context_len,
            udp_len,
        )
    };
    assert_eq!(staged.as_slice(&chunks), expected);
    stage.push(staged);

    let before = stage.capacity();
    recycle_stage(&mut stage);
    assert!(stage.is_empty());
    assert!(stage.capacity() <= RETAINED_DATAGRAMS);
    if before <= RETAINED_DATAGRAMS {
        assert_eq!(stage.capacity(), before);
    }

    let chunk_cap: usize = kani::any();
    kani::assume((1..=8192).contains(&chunk_cap));
    let mut chunk_buf: Vec<u8> = Vec::with_capacity(chunk_cap);
    chunk_buf.push(0);
    let chunk_before = chunk_buf.capacity();
    recycle_chunks(&mut chunk_buf);
    assert!(chunk_buf.is_empty());
    assert!(chunk_buf.capacity() <= RETAINED_CHUNKS);
    if chunk_before <= RETAINED_CHUNKS {
        assert_eq!(chunk_buf.capacity(), chunk_before);
    }

    let staged_n: usize = kani::any();
    let chunks_n: usize = kani::any();
    let bytes_n: usize = kani::any();
    let can_more = can_drain_more(staged_n, chunks_n, bytes_n, 32, MAX_BATCH_CHUNKS, 64 * 1024);
    assert_eq!(
        can_more,
        staged_n < 32 && chunks_n < MAX_BATCH_CHUNKS && bytes_n < 64 * 1024
    );
}

#[allow(dead_code)]
#[path = "../../../src/tunnel/resolver/strategy.rs"]
mod dns_strategy;

fn contains_u8(slice: &[u8], needle: u8) -> bool {
    let mut k = 0;
    while k < slice.len() {
        if slice[k] == needle {
            return true;
        }
        k += 1;
    }
    false
}

#[kani::proof]
#[kani::unwind(4)]
fn dns_ip_strategy_partition() {
    use dns_strategy::{IpFamilyOrder, partition_unique_into};

    // 0, 1 represent two distinct IPv4 addresses; 2, 3 represent two distinct IPv6 addresses.
    let mut addrs = [0u8; 3];
    for slot in &mut addrs {
        let pick: u8 = kani::any();
        kani::assume(pick < 4);
        *slot = pick;
    }
    let len: usize = kani::any();
    kani::assume(len <= addrs.len());
    let input = &addrs[..len];

    let order_idx: u8 = kani::any();
    kani::assume(order_idx < 4);
    let order = match order_idx {
        0 => IpFamilyOrder::Ipv6First,
        1 => IpFamilyOrder::Ipv4First,
        2 => IpFamilyOrder::Ipv4Only,
        _ => IpFamilyOrder::Ipv6Only,
    };

    let mut buf = [0u8; 3];
    let out_len = partition_unique_into(input, |x| x < 2, order, &mut buf);
    let out = &buf[..out_len];
    assert!(out_len <= len);

    for i in 0..out_len {
        assert!(contains_u8(input, out[i]));
        for j in (i + 1)..out_len {
            assert_ne!(out[i], out[j]);
        }
    }

    for &item in input {
        let expected = match order {
            IpFamilyOrder::Ipv4Only => item < 2,
            IpFamilyOrder::Ipv6Only => item >= 2,
            IpFamilyOrder::Ipv4First | IpFamilyOrder::Ipv6First => true,
        };
        assert_eq!(contains_u8(out, item), expected);
    }

    for i in 0..out_len {
        match order {
            IpFamilyOrder::Ipv4Only => {
                assert!(out[i] < 2);
            }
            IpFamilyOrder::Ipv6Only => {
                assert!(out[i] >= 2);
            }
            IpFamilyOrder::Ipv4First => {
                for j in (i + 1)..out_len {
                    assert!(!(out[i] >= 2 && out[j] < 2));
                }
            }
            IpFamilyOrder::Ipv6First => {
                for j in (i + 1)..out_len {
                    assert!(!(out[i] < 2 && out[j] >= 2));
                }
            }
        }
    }

    // First-occurrence order within each family must match input order.
    let first_index = |needle: u8| -> usize {
        let mut idx = 0;
        while idx < len {
            if input[idx] == needle {
                return idx;
            }
            idx += 1;
        }
        unreachable!()
    };
    for i in 0..out_len {
        for j in (i + 1)..out_len {
            if (out[i] < 2) == (out[j] < 2) {
                assert!(first_index(out[i]) < first_index(out[j]));
            }
        }
    }
}

#[kani::proof]
fn dns_failover_rejects_truncated() {
    use dns_strategy::{ResponseAction, classify_upstream_response};

    let truncated: bool = kani::any();
    let rcode: u8 = kani::any();
    kani::assume(rcode <= 15);
    let action = classify_upstream_response(truncated, rcode);

    if truncated {
        assert_eq!(action, ResponseAction::RetryNextUpstream);
    } else if rcode == 0 {
        assert_eq!(action, ResponseAction::AcceptAddresses);
    } else if rcode == 3 {
        assert_eq!(action, ResponseAction::AcceptNxDomain);
    } else {
        assert_eq!(action, ResponseAction::RetryNextUpstream);
    }

    // Two-upstream failover sequence: a truncated first response (e.g., over
    // TCP/DoT/DoH/DoQ) must continue to the backup upstream.
    let truncated2: bool = kani::any();
    let rcode2: u8 = kani::any();
    kani::assume(rcode2 <= 15);
    let mut accepted_from = None;
    for (idx, (tc, rc)) in [(truncated, rcode), (truncated2, rcode2)]
        .into_iter()
        .enumerate()
    {
        match classify_upstream_response(tc, rc) {
            ResponseAction::AcceptAddresses | ResponseAction::AcceptNxDomain => {
                accepted_from = Some(idx);
                break;
            }
            ResponseAction::RetryNextUpstream => {}
        }
    }
    if truncated && truncated2 {
        assert_eq!(accepted_from, None);
    } else if truncated && (rcode2 == 0 || rcode2 == 3) {
        assert_eq!(accepted_from, Some(1));
    }
}

#[kani::proof]
fn dns_udp_tcp_fallback_preserves_truncation() {
    use dns_strategy::{
        DualStackDecision, DualStackFamily, ExchangeAttemptOutcome, FailoverExhausted,
        FailoverState, FailoverStep, combine_dual_stack_decision,
    };

    let sample_all = |tag: u8| match tag % 6 {
        0 => ExchangeAttemptOutcome::Response {
            truncated: false,
            rcode: 0,
        },
        1 => ExchangeAttemptOutcome::Response {
            truncated: true,
            rcode: 0,
        },
        2 => ExchangeAttemptOutcome::Response {
            truncated: false,
            rcode: 2,
        },
        3 => ExchangeAttemptOutcome::SnapshotIncomplete,
        4 => ExchangeAttemptOutcome::TimedOut,
        _ => ExchangeAttemptOutcome::IoError,
    };

    let udp_outcome = sample_all(kani::any());
    let tcp_fallback_outcome = sample_all(kani::any());
    let backup_outcome = sample_all(kani::any());
    let has_backup: bool = kani::any();
    let is_udp: bool = kani::any();

    let mut state = FailoverState::default();
    let mut completed = false;
    let mut failed_incomplete_early = false;

    let udp_was_truncated = matches!(
        udp_outcome,
        ExchangeAttemptOutcome::Response {
            truncated: true,
            ..
        }
    );
    let primary_step = state.on_attempt(udp_outcome, is_udp);
    if udp_was_truncated {
        assert!(state.saw_truncated);
        if is_udp {
            assert_eq!(primary_step, FailoverStep::FallbackToTcp);
        } else {
            assert_eq!(primary_step, FailoverStep::RetryNextUpstream);
        }
    } else {
        assert_ne!(primary_step, FailoverStep::FallbackToTcp);
    }

    match primary_step {
        FailoverStep::AcceptAddresses | FailoverStep::AcceptNxDomain => {
            completed = true;
        }
        FailoverStep::FailSnapshotIncomplete => {
            failed_incomplete_early = true;
        }
        FailoverStep::RetryNextUpstream => {}
        FailoverStep::FallbackToTcp => {
            assert!(is_udp);
            assert!(state.saw_truncated);
            match state.on_attempt(tcp_fallback_outcome, false) {
                FailoverStep::AcceptAddresses | FailoverStep::AcceptNxDomain => {
                    completed = true;
                }
                FailoverStep::FailSnapshotIncomplete => {
                    failed_incomplete_early = true;
                }
                FailoverStep::RetryNextUpstream => {}
                FailoverStep::FallbackToTcp => unreachable!(),
            }
        }
    }

    if !completed && !failed_incomplete_early && has_backup {
        match state.on_attempt(backup_outcome, false) {
            FailoverStep::AcceptAddresses | FailoverStep::AcceptNxDomain => {
                completed = true;
            }
            FailoverStep::FailSnapshotIncomplete => {
                assert!(state.saw_truncated);
            }
            FailoverStep::RetryNextUpstream => {}
            FailoverStep::FallbackToTcp => unreachable!(),
        }
    }

    // Core invariant: whenever UDP reported TC=1 and neither TCP fallback nor a
    // backup upstream returned a complete response, failover exhausts as
    // SnapshotIncomplete and fails dual-stack combination closed in both orders.
    if udp_was_truncated && !completed {
        let exhausted = state.on_exhausted();
        assert_eq!(exhausted, FailoverExhausted::SnapshotIncomplete);

        let sibling = match kani::any::<u8>() % 5 {
            0 => DualStackFamily::Addresses,
            1 => DualStackFamily::Empty,
            2 => DualStackFamily::SnapshotIncomplete,
            3 => DualStackFamily::TimedOut,
            _ => DualStackFamily::OtherError,
        };
        assert_eq!(
            combine_dual_stack_decision(DualStackFamily::SnapshotIncomplete, sibling),
            DualStackDecision::FailFirst
        );
        if sibling != DualStackFamily::SnapshotIncomplete {
            assert_eq!(
                combine_dual_stack_decision(sibling, DualStackFamily::SnapshotIncomplete),
                DualStackDecision::FailSecond
            );
        }
    }
}

#[kani::proof]
fn dns_dual_stack_snapshot_completeness() {
    use dns_strategy::{DualStackDecision, DualStackFamily, combine_dual_stack_decision};

    let sample = |tag: u8| match tag % 5 {
        0 => DualStackFamily::Addresses,
        1 => DualStackFamily::Empty,
        2 => DualStackFamily::SnapshotIncomplete,
        3 => DualStackFamily::TimedOut,
        _ => DualStackFamily::OtherError,
    };
    let first = sample(kani::any());
    let second = sample(kani::any());
    let decision = combine_dual_stack_decision(first, second);

    match (first, second) {
        (DualStackFamily::SnapshotIncomplete, _) => {
            assert_eq!(decision, DualStackDecision::FailFirst);
        }
        (_, DualStackFamily::SnapshotIncomplete) => {
            assert_eq!(decision, DualStackDecision::FailSecond);
        }
        (
            DualStackFamily::Addresses | DualStackFamily::Empty,
            DualStackFamily::Addresses | DualStackFamily::Empty,
        ) => {
            assert_eq!(decision, DualStackDecision::CombineBoth);
        }
        (DualStackFamily::Addresses, DualStackFamily::TimedOut | DualStackFamily::OtherError) => {
            assert_eq!(decision, DualStackDecision::TakeFirst);
        }
        (DualStackFamily::TimedOut | DualStackFamily::OtherError, DualStackFamily::Addresses) => {
            assert_eq!(decision, DualStackDecision::TakeSecond);
        }
        (DualStackFamily::Empty, DualStackFamily::TimedOut | DualStackFamily::OtherError) => {
            assert_eq!(decision, DualStackDecision::FailSecond);
        }
        (DualStackFamily::TimedOut | DualStackFamily::OtherError, DualStackFamily::Empty) => {
            assert_eq!(decision, DualStackDecision::FailFirst);
        }
        (DualStackFamily::OtherError, DualStackFamily::TimedOut) => {
            assert_eq!(decision, DualStackDecision::FailSecond);
        }
        (DualStackFamily::TimedOut, DualStackFamily::TimedOut | DualStackFamily::OtherError)
        | (DualStackFamily::OtherError, DualStackFamily::OtherError) => {
            assert_eq!(decision, DualStackDecision::FailFirst);
        }
    }
}

#[kani::proof]
fn dns_permit_lifecycle() {
    use dns_strategy::{
        LookupMode, LookupOutcome, PermitAccounting, PermitReleaseTiming, permit_release_timing,
    };

    let local_cap: usize = kani::any();
    let global_cap: usize = kani::any();
    kani::assume((1..=8).contains(&local_cap));
    kani::assume((1..=4096).contains(&global_cap));

    let local_used: usize = kani::any();
    let global_used: usize = kani::any();
    let deferred_blocking: usize = kani::any();
    kani::assume(local_used <= local_cap && global_used <= global_cap);
    kani::assume(deferred_blocking <= local_used && deferred_blocking <= global_used);

    let mode = if kani::any() {
        LookupMode::Async
    } else {
        LookupMode::BlockingSystem
    };
    let cancel_before_global: bool = kani::any();
    let outcome = match kani::any::<u8>() {
        0 => LookupOutcome::Success,
        1 => LookupOutcome::UpstreamError,
        2 => LookupOutcome::Timeout,
        _ => LookupOutcome::Cancelled,
    };

    let initial = PermitAccounting {
        local_used,
        local_cap,
        global_used,
        global_cap,
        deferred_blocking,
    };
    let mut acct = initial;

    match acct.try_acquire_local() {
        Err(()) => {
            assert_eq!(local_used, local_cap);
            assert_eq!(acct, initial);
        }
        Ok(local) => {
            assert!(local_used < local_cap);
            assert_eq!(acct.local_used, local_used + 1);
            assert_eq!(acct.global_used, global_used);
            if cancel_before_global {
                acct.abort_local(local);
                assert_eq!(acct, initial);
                return;
            }
            match acct.try_acquire_global(local, mode) {
                Err(local) => {
                    assert_eq!(global_used, global_cap);
                    acct.abort_local(local);
                    assert_eq!(acct, initial);
                }
                Ok(permit) => {
                    assert!(global_used < global_cap);
                    assert_eq!(acct.local_used, local_used + 1);
                    assert_eq!(acct.global_used, global_used + 1);

                    let expected_deferred = matches!(
                        permit_release_timing(mode, outcome),
                        PermitReleaseTiming::DeferredUntilBlockingExit
                    );
                    match acct.finish(permit, outcome) {
                        None => {
                            assert!(!expected_deferred);
                            assert_eq!(acct, initial);
                        }
                        Some(blocking) => {
                            assert!(expected_deferred);
                            assert_eq!(acct.local_used, local_used + 1);
                            assert_eq!(acct.global_used, global_used + 1);
                            assert_eq!(acct.deferred_blocking, deferred_blocking + 1);
                            acct.finish_blocking(blocking);
                            assert_eq!(acct, initial);
                        }
                    }
                }
            }
        }
    }
}

#[allow(dead_code)]
#[path = "../../../src/tunnel/ip_scope/rules.rs"]
mod ip_scope_rules;

fn is_canonical_ranges<T: Ord + Copy + intervals::CheckedAddOne>(ranges: &[(T, T)]) -> bool {
    let mut i = 0;
    while i < ranges.len() {
        if ranges[i].0 > ranges[i].1 {
            return false;
        }
        if i + 1 < ranges.len()
            && !ranges[i]
                .1
                .checked_add_one()
                .is_some_and(|next| next < ranges[i + 1].0)
        {
            return false;
        }
        i += 1;
    }
    true
}

#[kani::proof]
#[kani::unwind(6)]
fn ipv4_subtract_intervals() {
    let (a1, b1, a2, b2, c1, d1, c2, d2, x): (u32, u32, u32, u32, u32, u32, u32, u32, u32) =
        kani::any();
    let (allow_len, deny_len): (usize, usize) = kani::any();
    kani::assume(allow_len <= 2 && deny_len <= 2);
    let allow_buf = [(a1, b1), (a2, b2)];
    let deny_buf = [(c1, d1), (c2, d2)];
    let allow = &allow_buf[..allow_len];
    let deny = &deny_buf[..deny_len];
    kani::assume(is_canonical_ranges(allow) && is_canonical_ranges(deny));

    let mut out = [(0u32, 0u32); 4];
    let out_len = intervals::subtract_intervals_into(allow, deny, &mut out);
    assert!(out_len <= allow_len + deny_len);
    let out = &out[..out_len];
    assert!(is_canonical_ranges(out));
    assert_eq!(
        intervals::contains_interval(x, out),
        intervals::contains_interval(x, allow) && !intervals::contains_interval(x, deny)
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn ipv6_subtract_intervals() {
    let (a, b, c, d, x): (u128, u128, u128, u128, u128) = kani::any();
    let (allow_len, deny_len): (usize, usize) = kani::any();
    kani::assume(allow_len <= 1 && deny_len <= 1);
    kani::assume(a <= b && c <= d);
    let allow_buf = [(a, b)];
    let deny_buf = [(c, d)];
    let allow = &allow_buf[..allow_len];
    let deny = &deny_buf[..deny_len];

    let mut out = [(0u128, 0u128); 2];
    let out_len = intervals::subtract_intervals_into(allow, deny, &mut out);
    assert!(out_len <= allow_len + deny_len);
    let out = &out[..out_len];
    assert!(is_canonical_ranges(out));
    assert_eq!(
        intervals::contains_interval(x, out),
        intervals::contains_interval(x, allow) && !intervals::contains_interval(x, deny)
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn policy_mapped_v6_equivalence() {
    let (a4s, a4e): (u32, u32) = kani::any();
    let (a6s, a6e, x): (u128, u128, u128) = kani::any();
    let (v4_alen, v6_alen): (usize, usize) = kani::any();
    kani::assume(v4_alen <= 1 && v6_alen <= 1);
    kani::assume(a4s <= a4e && a6s <= a6e);

    let v4_a = &[(a4s, a4e)][..v4_alen];
    let v6_a = &[(a6s, a6e)][..v6_alen];

    let mut scratch_v4 = [(0u32, 0u32); 1];
    let mut scratch_mapped = [(0u128, 0u128); 1];
    let mut scratch_v6_raw = [(0u128, 0u128); 1];
    let mut scratch_non_mapped = [(0u128, 0u128); 2];
    let mut scratch = intervals::MappedV6Scratch {
        v4: &mut scratch_v4,
        mapped: &mut scratch_mapped,
        v6_raw: &mut scratch_v6_raw,
        v6_non_mapped: &mut scratch_non_mapped,
    };
    let mut out = [(0u128, 0u128); 3];
    let out_len =
        intervals::effective_v6_with_mapped_v4_into(v4_a, &[], v6_a, &[], &mut scratch, &mut out);
    assert!(out_len <= 3);
    let out = &out[..out_len];
    assert!(is_canonical_ranges(out));

    let expected = if x >= intervals::IPV4_MAPPED_V6_START && x <= intervals::IPV4_MAPPED_V6_END {
        let x4 = (x - intervals::IPV4_MAPPED_V6_START) as u32;
        v4_alen == 1 && a4s <= x4 && x4 <= a4e
    } else {
        v6_alen == 1 && a6s <= x && x <= a6e
    };
    assert_eq!(intervals::contains_interval(x, out), expected);
}

#[kani::proof]
#[kani::unwind(3)]
fn connect_ip_scope_narrowing() {
    use ip_scope_rules::{
        MAX_ADVERTISED_ROUTES, RawTargetBounds, RouteAdvertisementError, ScopeError, ScopeFamily,
        allows_protocol, allows_target_addr, check_scoped_route_capacity, select_leased_families,
        validate_ipproto,
    };

    let raw_proto: Option<u8> = kani::any();
    let upper_proto: Option<u8> = kani::any();
    let ip_version: u8 = if kani::any() { 4 } else { 6 };
    match validate_ipproto(raw_proto) {
        Err(ScopeError::UnsupportedProtocolZero) => {
            assert_eq!(raw_proto, Some(0));
        }
        Err(_) => unreachable!(),
        Ok(scoped) => {
            assert_ne!(scoped, Some(0));
            assert_eq!(scoped, raw_proto);
            let proto_ok = allows_protocol(scoped, ip_version, upper_proto);
            match scoped {
                None => {
                    assert!(proto_ok);
                }
                Some(p) => {
                    let is_icmp = (ip_version == 4 && upper_proto == Some(1))
                        || (ip_version == 6 && upper_proto == Some(58));
                    assert_eq!(proto_ok, upper_proto == Some(p) || is_icmp);
                }
            }
        }
    }

    let kind: u8 = kani::any();
    let (s4, e4): (u32, u32) = kani::any();
    let (s6, e6): (u128, u128) = kani::any();
    kani::assume(s4 <= e4 && s6 <= e6);
    let bounds = match kind % 3 {
        0 => RawTargetBounds::Any,
        1 => RawTargetBounds::V4(s4, e4),
        _ => RawTargetBounds::V6(s6, e6),
    };
    let pkt_is_v4: bool = kani::any();
    let pkt4: u32 = kani::any();
    let pkt6: u128 = kani::any();
    let (v4_opt, v6_opt) = if pkt_is_v4 {
        (Some(pkt4), None)
    } else {
        (None, Some(pkt6))
    };
    let addr_ok = allows_target_addr(bounds, v4_opt, v6_opt);
    match bounds {
        RawTargetBounds::Any => {
            assert!(addr_ok);
        }
        RawTargetBounds::V4(s, e) => assert_eq!(addr_ok, pkt_is_v4 && s <= pkt4 && pkt4 <= e),
        RawTargetBounds::V6(s, e) => assert_eq!(addr_ok, !pkt_is_v4 && s <= pkt6 && pkt6 <= e),
    }

    let req_family = match kani::any::<u8>() % 3 {
        0 => None,
        1 => Some(ScopeFamily::V4),
        _ => Some(ScopeFamily::V6),
    };
    let is_scoped: bool = kani::any();
    let pol_v4: bool = kani::any();
    let pol_v6: bool = kani::any();
    let (want_v4, want_v6) = select_leased_families(req_family, is_scoped, pol_v4, pol_v6);
    if is_scoped {
        assert!(!want_v4 || (pol_v4 && !matches!(req_family, Some(ScopeFamily::V6))));
        assert!(!want_v6 || (pol_v6 && !matches!(req_family, Some(ScopeFamily::V4))));
    }

    let leased_v4: bool = kani::any();
    let leased_v6: bool = kani::any();
    let r4: usize = kani::any();
    let r6: usize = kani::any();
    kani::assume(r4 <= 512 && r6 <= 512);
    let active = (if leased_v4 { r4 } else { 0 }) + (if leased_v6 { r6 } else { 0 });
    match check_scoped_route_capacity(leased_v4, leased_v6, r4, r6) {
        Ok(total) => {
            assert_eq!(total, active);
            assert!((1..=MAX_ADVERTISED_ROUTES).contains(&total));
        }
        Err(RouteAdvertisementError::NoUsableFamily) => {
            assert_eq!(active, 0);
        }
        Err(RouteAdvertisementError::TooManyRoutes) => {
            assert!(active > MAX_ADVERTISED_ROUTES);
        }
    }
}

#[kani::proof]
fn account_protocol_and_revocation_monotonicity() {
    use account_rules::{ProxyProtocol, account_still_authorized, protocol_allowed};

    let global_enabled: bool = kani::any();
    let account_enabled: bool = kani::any();
    let allow_tcp: Option<bool> = kani::any();
    let allow_udp: Option<bool> = kani::any();
    let allow_ip: Option<bool> = kani::any();
    let protocol = match kani::any::<u8>() % 3 {
        0 => ProxyProtocol::Tcp,
        1 => ProxyProtocol::Udp,
        _ => ProxyProtocol::Ip,
    };

    let allowed = protocol_allowed(
        global_enabled,
        account_enabled,
        allow_tcp,
        allow_udp,
        allow_ip,
        protocol,
    );
    let override_allows = match protocol {
        ProxyProtocol::Tcp => allow_tcp.unwrap_or(true),
        ProxyProtocol::Udp => allow_udp.unwrap_or(true),
        ProxyProtocol::Ip => allow_ip.unwrap_or(true),
    };
    assert_eq!(
        allowed,
        global_enabled && account_enabled && override_allows
    );

    let current_enabled: bool = kani::any();
    let credential_matches: bool = kani::any();
    let policy_matches: bool = kani::any();
    let session_epoch: u64 = kani::any();
    let current_epoch: u64 = kani::any();
    assert_eq!(
        account_still_authorized(
            current_enabled,
            credential_matches,
            policy_matches,
            session_epoch,
            current_epoch,
        ),
        current_enabled && credential_matches && policy_matches && session_epoch == current_epoch
    );
}

#[kani::proof]
fn account_revocation_epoch_monotonicity() {
    use account_rules::{account_still_authorized, next_revocation_epoch};

    let e0: u64 = kani::any();
    let e1: u64 = kani::any();
    let e2: u64 = kani::any();
    kani::assume(e0 < e1 && e1 < e2);

    let present1: bool = kani::any();
    let enabled1: bool = kani::any();
    let unchanged1: bool = kani::any();
    let present2: bool = kani::any();
    let enabled2: bool = kani::any();
    let unchanged2: bool = kani::any();

    let epoch1 = if present1 {
        Some(next_revocation_epoch(
            Some(e0),
            true,
            enabled1,
            unchanged1,
            e1,
        ))
    } else {
        None
    };
    let still_auth_t1 = present1
        && epoch1.is_some_and(|cur| account_still_authorized(enabled1, unchanged1, true, e0, cur));
    assert_eq!(still_auth_t1, present1 && enabled1 && unchanged1);

    let epoch2 = if present2 {
        Some(next_revocation_epoch(
            epoch1,
            present1 && enabled1,
            enabled2,
            unchanged2,
            e2,
        ))
    } else {
        None
    };

    // Even when reload 2 restores identical bindings/policy to t0, an intermediate
    // disable, removal, or edit at t1 permanently revokes any t0 session.
    let still_auth_old_t2 = present2
        && epoch2.is_some_and(|cur| account_still_authorized(enabled2, true, true, e0, cur));
    let continuously_unchanged =
        present1 && enabled1 && unchanged1 && present2 && enabled2 && unchanged2;
    assert_eq!(still_auth_old_t2, continuously_unchanged);

    if !present1 || !enabled1 || !unchanged1 {
        assert!(!still_auth_old_t2);
    }

    // A fresh session minted under t2's epoch is authorized iff t2 is present & enabled.
    if let Some(fresh_e2) = epoch2 {
        assert_eq!(
            account_still_authorized(enabled2, true, true, fresh_e2, fresh_e2),
            enabled2
        );
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn account_connect_ip_bidirectional_policy_monotonicity() {
    use account_rules::{connect_ip_egress_allowed, connect_ip_ingress_allowed};
    use ip_scope_rules::{RawTargetBounds, allows_protocol, allows_target_addr};

    // Outer CONNECT-IP policy -> account-narrowed CONNECT-IP policy (IPv4 canonical ranges, zero heap).
    let (oa1, oa2, od1, od2): (u32, u32, u32, u32) = kani::any();
    let (aa1, aa2, ad1, ad2): (u32, u32, u32, u32) = kani::any();
    kani::assume(oa1 <= oa2 && od1 <= od2 && aa1 <= aa2 && ad1 <= ad2);
    let account_has_allow: bool = kani::any();

    let outer_allow = [(oa1, oa2)];
    let outer_deny = [(od1, od2)];
    let mut acct_allow_buf = [(0u32, 0u32); 2];
    let acct_allow_len = if account_has_allow {
        intervals::intersect_intervals_into(&outer_allow, &[(aa1, aa2)], &mut acct_allow_buf)
    } else {
        acct_allow_buf[0] = outer_allow[0];
        1
    };
    let acct_allow = &acct_allow_buf[..acct_allow_len];

    let mut acct_deny_buf = [(0u32, 0u32); 2];
    let acct_deny_len =
        intervals::union_canonical_into(&outer_deny, &[(ad1, ad2)], &mut acct_deny_buf);
    let acct_deny = &acct_deny_buf[..acct_deny_len];

    let outer_allows = |ip: u32| {
        intervals::contains_interval(ip, &outer_allow)
            && !intervals::contains_interval(ip, &outer_deny)
    };
    let acct_allows = |ip: u32| {
        intervals::contains_interval(ip, acct_allow) && !intervals::contains_interval(ip, acct_deny)
    };

    let has_target_scope: bool = kani::any();
    let (s_start, s_end): (u32, u32) = kani::any();
    kani::assume(s_start <= s_end);
    let bounds = if has_target_scope {
        RawTargetBounds::V4(s_start, s_end)
    } else {
        RawTargetBounds::Any
    };
    let scoped_proto: Option<u8> = kani::any();
    kani::assume(scoped_proto != Some(0));

    let src_assigned: bool = kani::any();
    let egress_dst: u32 = kani::any();
    let egress_proto: Option<u8> = kani::any();
    let ingress_src: u32 = kani::any();
    let ingress_proto: Option<u8> = kani::any();

    let scope_egress_ok = allows_target_addr(bounds, Some(egress_dst), None)
        && allows_protocol(scoped_proto, 4, egress_proto);
    let scope_ingress_ok = allows_target_addr(bounds, Some(ingress_src), None)
        && allows_protocol(scoped_proto, 4, ingress_proto);

    let outer_egress =
        connect_ip_egress_allowed(src_assigned, outer_allows(egress_dst), scope_egress_ok);
    let acct_egress =
        connect_ip_egress_allowed(src_assigned, acct_allows(egress_dst), scope_egress_ok);
    assert!(!acct_egress || outer_egress);

    // Ordinary ingress packets (no ICMP error exception) must obey account IP policy on both
    // scoped and unscoped tunnels and never widen the outer policy.
    let outer_ordinary_ingress =
        connect_ip_ingress_allowed(outer_allows(ingress_src), scope_ingress_ok, false);
    let acct_ordinary_ingress =
        connect_ip_ingress_allowed(acct_allows(ingress_src), scope_ingress_ok, false);
    assert!(!acct_ordinary_ingress || outer_ordinary_ingress);
    if !acct_allows(ingress_src) {
        assert!(!acct_ordinary_ingress);
    }

    // RFC 9484 §6 quoted ICMP error exception permits ingress iff the embedded outbound target
    // passes both the narrowed account IP policy and tunnel scope.
    let is_icmp = ingress_proto == Some(1);
    let dst_assigned: bool = kani::any();
    let quoted_src_matches_dst: bool = kani::any();
    let quoted_dst: u32 = kani::any();
    let quoted_proto: Option<u8> = kani::any();
    let quoted_scope_ok = allows_target_addr(bounds, Some(quoted_dst), None)
        && allows_protocol(scoped_proto, 4, quoted_proto);

    let outer_quoted_ok = is_icmp
        && dst_assigned
        && quoted_src_matches_dst
        && outer_allows(quoted_dst)
        && quoted_scope_ok;
    let acct_quoted_ok = is_icmp
        && dst_assigned
        && quoted_src_matches_dst
        && acct_allows(quoted_dst)
        && quoted_scope_ok;

    let outer_ingress =
        connect_ip_ingress_allowed(outer_allows(ingress_src), scope_ingress_ok, outer_quoted_ok);
    let acct_ingress =
        connect_ip_ingress_allowed(acct_allows(ingress_src), scope_ingress_ok, acct_quoted_ok);
    assert!(!acct_ingress || outer_ingress);
    if !acct_allows(ingress_src) && (!acct_allows(quoted_dst) || !is_icmp || !dst_assigned) {
        assert!(!acct_ingress);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn account_port_and_cidr_narrowing() {
    use account_rules::narrow_ports_into;

    // Three-layer port narrowing (`global/unrestricted -> listener -> account`), zero-heap.
    let listener_some: bool = kani::any();
    let account_some: bool = kani::any();
    let listener_len: usize = kani::any();
    let account_len: usize = kani::any();
    kani::assume(listener_len <= 2 && account_len <= 2);
    let l_buf: [u16; 2] = kani::any();
    let a_buf: [u16; 2] = kani::any();
    if listener_len == 2 {
        kani::assume(l_buf[0] < l_buf[1]);
    }
    if account_len == 2 {
        kani::assume(a_buf[0] < a_buf[1]);
    }
    let listener = listener_some.then_some(&l_buf[..listener_len]);
    let account = account_some.then_some(&a_buf[..account_len]);
    let mut port_out = [0u16; 2];
    let narrowed_len = narrow_ports_into(listener, account, &mut port_out);
    assert_eq!(
        narrowed_len.is_none(),
        listener.is_none() && account.is_none()
    );

    let probe_port: u16 = kani::any();
    let in_slice = |slice: &[u16], port: u16| slice.iter().any(|&p| p == port);
    if let Some(len) = narrowed_len {
        let ports = &port_out[..len];
        if len == 2 {
            assert!(ports[0] < ports[1]);
        }
        assert_eq!(
            in_slice(ports, probe_port),
            listener.is_none_or(|s| in_slice(s, probe_port))
                && account.is_none_or(|s| in_slice(s, probe_port))
        );
    }

    // Three-layer IPv4 CIDR narrowing (`global -> listener -> account`), zero-heap.
    let (ag1, ag2, dg1, dg2): (u32, u32, u32, u32) = kani::any();
    let (al1, al2, dl1, dl2): (u32, u32, u32, u32) = kani::any();
    let (aa1, aa2, da1, da2): (u32, u32, u32, u32) = kani::any();
    kani::assume(ag1 <= ag2 && dg1 <= dg2);
    kani::assume(al1 <= al2 && dl1 <= dl2);
    kani::assume(aa1 <= aa2 && da1 <= da2);
    let listener_has_allow: bool = kani::any();
    let account_has_allow: bool = kani::any();

    let g_allow = [(ag1, ag2)];
    let g_deny = [(dg1, dg2)];

    let mut l_allow_buf = [(0u32, 0u32); 2];
    let l_allow_len = if listener_has_allow {
        intervals::intersect_intervals_into(&g_allow, &[(al1, al2)], &mut l_allow_buf)
    } else {
        l_allow_buf[0] = g_allow[0];
        1
    };
    let l_allow = &l_allow_buf[..l_allow_len];

    let mut l_deny_buf = [(0u32, 0u32); 2];
    let l_deny_len = intervals::union_canonical_into(&g_deny, &[(dl1, dl2)], &mut l_deny_buf);
    let l_deny = &l_deny_buf[..l_deny_len];

    let mut a_allow_buf = [(0u32, 0u32); 3];
    let a_allow_len = if account_has_allow {
        intervals::intersect_intervals_into(l_allow, &[(aa1, aa2)], &mut a_allow_buf)
    } else {
        for idx in 0..l_allow_len {
            a_allow_buf[idx] = l_allow[idx];
        }
        l_allow_len
    };
    let a_allow = &a_allow_buf[..a_allow_len];

    let mut a_deny_buf = [(0u32, 0u32); 3];
    let a_deny_len = intervals::union_canonical_into(l_deny, &[(da1, da2)], &mut a_deny_buf);
    let a_deny = &a_deny_buf[..a_deny_len];

    let x: u32 = kani::any();
    let allowed_global =
        intervals::contains_interval(x, &g_allow) && !intervals::contains_interval(x, &g_deny);
    let allowed_listener =
        intervals::contains_interval(x, l_allow) && !intervals::contains_interval(x, l_deny);
    let allowed_account =
        intervals::contains_interval(x, a_allow) && !intervals::contains_interval(x, a_deny);

    assert!(!allowed_listener || allowed_global);
    assert!(!allowed_account || allowed_listener);
    assert_eq!(
        allowed_account,
        allowed_global
            && (!listener_has_allow || (al1 <= x && x <= al2))
            && !(dl1 <= x && x <= dl2)
            && (!account_has_allow || (aa1 <= x && x <= aa2))
            && !(da1 <= x && x <= da2)
    );
}

#[kani::proof]
fn account_tunnel_quota_accounting() {
    use account_rules::{quota_admit_step, quota_release_step};

    let active: usize = kani::any();
    let has_limit: bool = kani::any();
    let cap: usize = kani::any();
    let limit = has_limit.then_some(cap);
    let (admitted, next) = quota_admit_step(active, limit);

    if admitted {
        assert!(active < usize::MAX);
        assert_eq!(next, active + 1);
        assert!(limit.is_none_or(|c| next <= c));
        assert_eq!(quota_release_step(next), active);
    } else {
        assert_eq!(next, active);
        assert!(active == usize::MAX || limit.is_some_and(|c| active >= c));
    }
    assert_eq!(quota_release_step(0), 0);
}

#[kani::proof]
fn account_shared_cap_consistency() {
    use account_rules::{quota_admit_step, quota_release_step, shared_account_cap_consistent};

    let cap_a: Option<usize> = kani::any();
    let cap_b: Option<usize> = kani::any();
    let cap_c: Option<usize> = kani::any();
    let active: usize = kani::any();

    let consistent = shared_account_cap_consistent(cap_a, cap_b);
    assert_eq!(consistent, cap_a == cap_b);
    assert_eq!(consistent, shared_account_cap_consistent(cap_b, cap_a));
    if consistent && shared_account_cap_consistent(cap_b, cap_c) {
        assert!(shared_account_cap_consistent(cap_a, cap_c));
    }
    if let (Some(a), Some(b)) = (cap_a, cap_b)
        && a != b
    {
        assert!(!consistent);
    }
    if cap_a.is_some() != cap_b.is_some() {
        assert!(!consistent);
    }

    if consistent {
        let (admit_a, next_a) = quota_admit_step(active, cap_a);
        let (admit_b, next_b) = quota_admit_step(active, cap_b);
        assert_eq!(admit_a, admit_b);
        assert_eq!(next_a, next_b);

        if admit_a {
            let (_admit_second, after_second) = quota_admit_step(next_a, cap_b);
            assert!(cap_a.is_none_or(|c| after_second <= c));
            assert!(cap_b.is_none_or(|c| after_second <= c));
            assert_eq!(quota_release_step(next_a), active);
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn connect_ip_mtu_and_ptb_limiter() {
    use ip_mtu::{
        H2IpDrainState, IPV6_MIN_TUNNEL_MTU, MAX_PMTUD_MAX_PROBES, MIN_PMTUD_MAX_PROBES,
        effective_h3_ip_mtu, ptb_limiter_step, should_abort_h3_ipv6_tunnel,
        should_revalidate_pmtu_on_migration, validate_pmtud_max_probes,
    };

    let probes: u8 = kani::any();
    assert_eq!(
        validate_pmtud_max_probes(probes),
        (MIN_PMTUD_MAX_PROBES..=MAX_PMTUD_MAX_PROBES).contains(&probes)
    );

    let discover_pmtu: bool = kani::any();
    let rebound: bool = kani::any();
    assert_eq!(
        should_revalidate_pmtu_on_migration(discover_pmtu, rebound),
        discover_pmtu && rebound
    );

    let writable: Option<usize> = kani::any();
    let hdr_len: usize = kani::any();
    match (writable, effective_h3_ip_mtu(writable, hdr_len)) {
        (None, None) => {}
        (Some(w), Some(m)) => assert_eq!(m, w.saturating_sub(hdr_len)),
        _ => panic!("effective_h3_ip_mtu diverged from Option::map"),
    }

    let native_datagrams: bool = kani::any();
    let has_ipv6: bool = kani::any();
    let effective_mtu: Option<usize> = kani::any();
    assert_eq!(
        should_abort_h3_ipv6_tunnel(native_datagrams, has_ipv6, effective_mtu),
        native_datagrams && has_ipv6 && effective_mtu.is_none_or(|mtu| mtu < IPV6_MIN_TUNNEL_MTU)
    );

    let close_control_first: bool = kani::any();
    let mut drain = H2IpDrainState::new();
    assert!(!drain.is_finished() && drain.accepts_tun_returns());
    if close_control_first {
        drain.close_control();
        assert!(!drain.is_finished());
        assert!(!drain.accepts_tun_returns());
        drain.close_ptb();
    } else {
        drain.close_ptb();
        assert!(!drain.is_finished());
        assert!(drain.accepts_tun_returns());
        drain.close_control();
    }
    assert!(drain.is_finished() && !drain.accepts_tun_returns());

    let tokens: u32 = kani::any();
    let carry: u64 = kani::any();
    let elapsed: u64 = kani::any();
    let burst: u32 = kani::any();
    let interval: u64 = kani::any();
    kani::assume(burst <= 8);
    let (allowed, next_tokens, next_carry) =
        ptb_limiter_step(tokens, carry, elapsed, burst, interval);
    assert!(next_tokens <= burst);
    if burst == 0 {
        assert!(!allowed);
        assert_eq!(next_tokens, 0);
        assert_eq!(next_carry, 0);
    } else if interval > 0 {
        assert!(next_carry < interval);
    } else {
        assert!(allowed);
        assert_eq!(next_tokens, burst - 1);
        assert_eq!(next_carry, 0);
    }

    // Over `burst + 1` zero-elapsed calls at most `burst` succeed.
    if burst > 0 && interval > 0 {
        let mut cur_tokens = burst;
        let mut cur_carry = 0u64;
        let mut admitted = 0u32;
        for _ in 0..=burst {
            let (ok, nt, nc) = ptb_limiter_step(cur_tokens, cur_carry, 0, burst, interval);
            cur_tokens = nt;
            cur_carry = nc;
            if ok {
                admitted += 1;
            }
        }
        assert_eq!(admitted, burst);

        // One refill interval recovers liveness from zero tokens.
        let (recovered, _, _) = ptb_limiter_step(0, 0, interval, burst, interval);
        assert!(recovered);
    }
}

#[kani::proof]
fn connect_ip_ipv6_pmtud_state_machine() {
    use ip_mtu::{
        IPV6_MIN_TUNNEL_MTU, Ipv6MtuStatus, MIGRATED_PROBE_CONFIRM_FLOOR_MS,
        MIGRATED_PROBE_RECHECK_US, MIN_QUIC_DGRAM_FRAME_OVERHEAD, MIN_QUIC_PACKET_OVERHEAD,
        MigratedProbeEvalInput, MigratedProbeOutcome, PathMtuValidation, QUIC_DGRAM_FRAME_OVERHEAD,
        QUIC_MIN_UDP_PAYLOAD_SIZE, advance_probe_recheck_deadline_us, classify_h3_ipv6_mtu,
        effective_quic_write_caps, evaluate_migrated_probe_step, front_probe_cap,
        max_dgram_payload_for_outer_udp_cap, max_probable_h3_ip_mtu,
        migrated_ordinary_outer_udp_cap, migrated_probe_loss_window_ms,
        migrated_send_outer_udp_cap, validated_forwarding_h3_ip_mtu, validated_h3_ip_mtu,
    };

    let local_max: usize = kani::any();
    let has_peer_udp: bool = kani::any();
    let peer_udp_raw: u64 = kani::any();
    let peer_udp = has_peer_udp.then_some(peer_udp_raw);
    let has_peer_frame: bool = kani::any();
    let peer_frame_raw: u64 = kani::any();
    let peer_frame = has_peer_frame.then_some(peer_frame_raw);
    let hdr_len: usize = kani::any();

    let ceiling = max_probable_h3_ip_mtu(local_max, peer_udp, peer_frame, hdr_len);
    match (peer_frame, ceiling) {
        (None, None) => {}
        (Some(frame), Some(c)) => {
            let udp_cap = match peer_udp {
                Some(pu) => local_max.min(pu as usize),
                None => local_max,
            };
            let max_expected = udp_cap
                .saturating_sub(MIN_QUIC_PACKET_OVERHEAD)
                .min(frame as usize)
                .saturating_sub(MIN_QUIC_DGRAM_FRAME_OVERHEAD)
                .saturating_sub(hdr_len);
            assert_eq!(c, max_expected);
            assert!(c <= local_max);
            assert!(c <= frame as usize);
        }
        _ => panic!("max_probable_h3_ip_mtu Some/None mismatch with peer_max_datagram_frame_size"),
    }

    let native_datagrams: bool = kani::any();
    let has_writable: bool = kani::any();
    let writable_raw: usize = kani::any();
    let dgram_writable = has_writable.then_some(writable_raw);
    let has_active_pmtu: bool = kani::any();
    let active_pmtu_raw: usize = kani::any();
    let active_path_pmtu = has_active_pmtu.then_some(active_pmtu_raw);
    let dcid_len: usize = kani::any();
    let has_ipv6: bool = kani::any();
    let pmtu_confirmed: bool = kani::any();
    let probe_deadline_expired: bool = kani::any();

    let verified_inner_mtu: usize = kani::any();
    let verified_outer_mtu: usize = kani::any();
    let validation_tag: u8 = kani::any();
    kani::assume(validation_tag <= 4);
    let path_validation = match validation_tag {
        0 => PathMtuValidation::DiscoveryDisabled,
        1 => PathMtuValidation::NativePmtud {
            confirmed: pmtu_confirmed,
        },
        2 => PathMtuValidation::MigratedUnverified,
        3 => PathMtuValidation::MigratedVerified {
            verified_inner_mtu,
            verified_outer_mtu,
        },
        _ => PathMtuValidation::MigratedFailed,
    };

    let effective_mtu = validated_h3_ip_mtu(dgram_writable, active_path_pmtu, dcid_len, hdr_len);
    let path_overhead = MIN_QUIC_PACKET_OVERHEAD
        .saturating_add(dcid_len)
        .saturating_add(QUIC_DGRAM_FRAME_OVERHEAD)
        .saturating_add(hdr_len);
    match (dgram_writable, active_path_pmtu, effective_mtu) {
        (None, _, None) | (_, None, None) => {}
        (Some(writable), Some(path_pmtu), Some(mtu)) => {
            let writable_inner = writable.saturating_sub(hdr_len);
            let path_inner = path_pmtu.saturating_sub(path_overhead);
            assert_eq!(mtu, writable_inner.min(path_inner));
            assert!(mtu <= writable_inner);
            assert!(mtu <= path_inner);
        }
        _ => panic!("validated_h3_ip_mtu Some/None mismatch"),
    }

    let status = classify_h3_ipv6_mtu(
        native_datagrams,
        has_ipv6,
        effective_mtu,
        path_validation,
        ceiling,
        probe_deadline_expired,
    );
    let forwarding_mtu = validated_forwarding_h3_ip_mtu(
        dgram_writable,
        active_path_pmtu,
        dcid_len,
        hdr_len,
        path_validation,
    );

    // Migrated forwarding MTU upper-bound invariant:
    // forwarding MTU never exceeds validated candidate MTU, never exceeds the
    // independently verified inner size on MigratedVerified, and remains bounded
    // to QUIC's 1200-byte baseline while unverified or failed.
    match (effective_mtu, forwarding_mtu) {
        (None, None) => {}
        (Some(eff), Some(fwd)) => {
            assert!(fwd <= eff);
        }
        _ => panic!("validated_forwarding_h3_ip_mtu Some/None mismatch"),
    }
    match path_validation {
        PathMtuValidation::DiscoveryDisabled | PathMtuValidation::NativePmtud { .. } => {
            assert_eq!(forwarding_mtu, effective_mtu);
        }
        PathMtuValidation::MigratedVerified {
            verified_inner_mtu,
            verified_outer_mtu,
        } => {
            let outer_inner = max_dgram_payload_for_outer_udp_cap(verified_outer_mtu, dcid_len)
                .saturating_sub(hdr_len);
            assert!(
                forwarding_mtu.is_none_or(|fwd| fwd <= verified_inner_mtu && fwd <= outer_inner)
            );
            assert!(
                forwarding_mtu.is_none_or(|fwd| fwd.saturating_add(path_overhead)
                    <= verified_outer_mtu
                    || verified_outer_mtu < path_overhead)
            );
        }
        PathMtuValidation::MigratedUnverified | PathMtuValidation::MigratedFailed => {
            let baseline_cap = QUIC_MIN_UDP_PAYLOAD_SIZE.saturating_sub(path_overhead);
            assert!(forwarding_mtu.is_none_or(|fwd| fwd <= baseline_cap));
        }
    }

    // Outer UDP serialization cap invariant across both primary write_cap and BufferTooShort fallback_cap:
    // ordinary packets on migrated paths cannot coalesce past verified_outer_mtu (or 1200 B when
    // unverified/failed), while only a probe at the head of the queue may use additional space.
    let max_packet_size: usize = kani::any();
    let listener_max_datagram_size: usize = kani::any();
    let hard_max_datagram_size: usize = kani::any();
    let has_queued_probe: bool = kani::any();
    let queued_probe_outer_len_raw: usize = kani::any();
    let sent: usize = kani::any();
    let target: usize = kani::any();
    let queued_probe_outer_len = if has_queued_probe {
        front_probe_cap(target, sent, queued_probe_outer_len_raw)
    } else {
        None
    };
    if has_queued_probe && sent.checked_add(1) == Some(target) {
        assert_eq!(queued_probe_outer_len, Some(queued_probe_outer_len_raw));
    } else {
        assert_eq!(queued_probe_outer_len, None);
    }
    let caps = effective_quic_write_caps(
        max_packet_size,
        listener_max_datagram_size,
        hard_max_datagram_size,
        path_validation,
        queued_probe_outer_len,
    );
    let uncapped_write_cap = max_packet_size
        .max(listener_max_datagram_size)
        .min(hard_max_datagram_size);
    assert!(caps.write_cap <= uncapped_write_cap);
    assert!(caps.fallback_cap <= hard_max_datagram_size);
    assert!(caps.write_cap <= caps.fallback_cap);

    let ordinary_outer_cap = migrated_ordinary_outer_udp_cap(path_validation);
    let send_outer_cap = migrated_send_outer_udp_cap(path_validation, queued_probe_outer_len);
    match path_validation {
        PathMtuValidation::DiscoveryDisabled | PathMtuValidation::NativePmtud { .. } => {
            assert_eq!(ordinary_outer_cap, None);
            assert_eq!(send_outer_cap, None);
            assert_eq!(caps.write_cap, uncapped_write_cap);
            assert_eq!(caps.fallback_cap, hard_max_datagram_size);
        }
        PathMtuValidation::MigratedVerified {
            verified_outer_mtu, ..
        } => {
            assert_eq!(ordinary_outer_cap, Some(verified_outer_mtu));
            if let Some(probe_outer) = queued_probe_outer_len {
                let bound = verified_outer_mtu.max(probe_outer);
                assert_eq!(send_outer_cap, Some(bound));
                assert!(caps.write_cap <= bound);
                assert!(caps.fallback_cap <= bound);
                assert_eq!(caps.write_cap, uncapped_write_cap.min(bound));
                assert_eq!(caps.fallback_cap, hard_max_datagram_size.min(bound));
            } else {
                assert_eq!(send_outer_cap, Some(verified_outer_mtu));
                assert!(caps.write_cap <= verified_outer_mtu);
                assert!(caps.fallback_cap <= verified_outer_mtu);
            }
        }
        PathMtuValidation::MigratedUnverified | PathMtuValidation::MigratedFailed => {
            assert_eq!(ordinary_outer_cap, Some(QUIC_MIN_UDP_PAYLOAD_SIZE));
            if let Some(probe_outer) = queued_probe_outer_len {
                let bound = QUIC_MIN_UDP_PAYLOAD_SIZE.max(probe_outer);
                assert_eq!(send_outer_cap, Some(bound));
                assert_eq!(caps.write_cap, uncapped_write_cap.min(bound));
                assert_eq!(caps.fallback_cap, hard_max_datagram_size.min(bound));
            } else {
                assert_eq!(send_outer_cap, Some(QUIC_MIN_UDP_PAYLOAD_SIZE));
                assert!(caps.write_cap <= QUIC_MIN_UDP_PAYLOAD_SIZE);
                assert!(caps.fallback_cap <= QUIC_MIN_UDP_PAYLOAD_SIZE);
            }
        }
    }

    if !native_datagrams || !has_ipv6 {
        assert_eq!(status, Ipv6MtuStatus::ConfirmedSufficient);
    } else {
        let ceiling_ok = ceiling.is_some_and(|c| c >= IPV6_MIN_TUNNEL_MTU);
        let effective_ok = effective_mtu.is_some_and(|m| m >= IPV6_MIN_TUNNEL_MTU);

        // Anti-candidate-inflation invariant: an active path below 1280 (or unknown)
        // or peer DATAGRAM framing below 1280 can NEVER reach ConfirmedSufficient.
        if active_path_pmtu.is_none_or(|p| p.saturating_sub(path_overhead) < IPV6_MIN_TUNNEL_MTU)
            || dgram_writable.is_none_or(|w| w.saturating_sub(hdr_len) < IPV6_MIN_TUNNEL_MTU)
        {
            assert_ne!(status, Ipv6MtuStatus::ConfirmedSufficient);
        }

        match path_validation {
            PathMtuValidation::DiscoveryDisabled => {
                if effective_ok {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedSufficient);
                } else {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
                }
            }
            PathMtuValidation::NativePmtud { confirmed } => {
                if effective_ok {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedSufficient);
                } else if !confirmed && !probe_deadline_expired && ceiling_ok {
                    assert_eq!(status, Ipv6MtuStatus::Probing);

                    // Valid transitions out of NativePmtud::Probing:
                    let raised_writable: usize = kani::any();
                    let raised_path_pmtu: usize = kani::any();
                    kani::assume(raised_writable.saturating_sub(hdr_len) >= IPV6_MIN_TUNNEL_MTU);
                    kani::assume(
                        raised_path_pmtu.saturating_sub(path_overhead) >= IPV6_MIN_TUNNEL_MTU,
                    );
                    let raised_effective = validated_h3_ip_mtu(
                        Some(raised_writable),
                        Some(raised_path_pmtu),
                        dcid_len,
                        hdr_len,
                    );
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            raised_effective,
                            PathMtuValidation::NativePmtud { confirmed: true },
                            ceiling,
                            false,
                        ),
                        Ipv6MtuStatus::ConfirmedSufficient
                    );
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            effective_mtu,
                            PathMtuValidation::NativePmtud { confirmed: true },
                            ceiling,
                            false,
                        ),
                        Ipv6MtuStatus::ConfirmedInsufficient
                    );
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            effective_mtu,
                            PathMtuValidation::NativePmtud { confirmed: false },
                            ceiling,
                            true,
                        ),
                        Ipv6MtuStatus::ConfirmedInsufficient
                    );
                } else {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
                }
            }
            PathMtuValidation::MigratedUnverified => {
                // Key invariant: an unverified migrated path lacking native Pmtud
                // NEVER reaches ConfirmedSufficient regardless of recovery.max_datagram_size()
                // or dgram_max_writable_len().
                assert_ne!(status, Ipv6MtuStatus::ConfirmedSufficient);
                if !probe_deadline_expired && effective_ok && ceiling_ok {
                    assert_eq!(status, Ipv6MtuStatus::Probing);
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            effective_mtu,
                            PathMtuValidation::MigratedVerified {
                                verified_inner_mtu: IPV6_MIN_TUNNEL_MTU,
                                verified_outer_mtu: 1326,
                            },
                            ceiling,
                            false,
                        ),
                        Ipv6MtuStatus::ConfirmedSufficient
                    );
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            effective_mtu,
                            PathMtuValidation::MigratedFailed,
                            ceiling,
                            false,
                        ),
                        Ipv6MtuStatus::ConfirmedInsufficient
                    );
                    assert_eq!(
                        classify_h3_ipv6_mtu(
                            true,
                            true,
                            effective_mtu,
                            PathMtuValidation::MigratedUnverified,
                            ceiling,
                            true,
                        ),
                        Ipv6MtuStatus::ConfirmedInsufficient
                    );
                } else {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
                }
            }
            PathMtuValidation::MigratedVerified {
                verified_inner_mtu,
                verified_outer_mtu,
            } => {
                if effective_ok
                    && verified_inner_mtu >= IPV6_MIN_TUNNEL_MTU
                    && verified_outer_mtu >= IPV6_MIN_TUNNEL_MTU
                {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedSufficient);
                } else {
                    assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
                }
            }
            PathMtuValidation::MigratedFailed => {
                assert_eq!(status, Ipv6MtuStatus::ConfirmedInsufficient);
            }
        }
    }

    // Verify pure migrated-path probe evaluation state machine and loss window calculation.
    let eval_input = MigratedProbeEvalInput {
        attempts: kani::any(),
        max_probes: kani::any(),
        probe_wire_len: kani::any(),
        in_flight_before_ub: kani::any(),
        sent_after: kani::any(),
        acked_since_before: kani::any(),
        acked_since_send: kani::any(),
        dgram_lost_increased: kani::any(),
        path_lost_bytes_delta: kani::any(),
        spurious_lost_increased: kani::any(),
        pto_fired: kani::any(),
        loss_window_elapsed: kani::any(),
        quic_timeout_due: kani::any(),
        probe_deadline_expired: kani::any(),
    };
    let outcome = evaluate_migrated_probe_step(eval_input);
    let lost_detected = eval_input.dgram_lost_increased
        || (eval_input.probe_wire_len > 0
            && eval_input.path_lost_bytes_delta >= eval_input.probe_wire_len);
    if lost_detected {
        if !eval_input.probe_deadline_expired && eval_input.attempts < eval_input.max_probes {
            assert_eq!(outcome, MigratedProbeOutcome::ProbeLost);
        } else {
            assert_eq!(outcome, MigratedProbeOutcome::Failed);
        }
    }
    if eval_input.probe_wire_len == 0 || eval_input.spurious_lost_increased {
        assert_ne!(outcome, MigratedProbeOutcome::Verified);
    }
    if outcome == MigratedProbeOutcome::Verified {
        assert!(!lost_detected);
        assert!(!eval_input.spurious_lost_increased);
        assert!(eval_input.probe_wire_len > 0);
        let fast_path = eval_input.acked_since_before >= eval_input.probe_wire_len
            && eval_input.acked_since_before
                > eval_input
                    .in_flight_before_ub
                    .saturating_add(eval_input.sent_after);
        let slow_path = eval_input.loss_window_elapsed
            && !eval_input.quic_timeout_due
            && !eval_input.pto_fired
            && eval_input.acked_since_send >= eval_input.probe_wire_len;
        assert!(fast_path || slow_path);
    }
    if eval_input.probe_deadline_expired {
        assert_ne!(outcome, MigratedProbeOutcome::Pending);
        assert_ne!(outcome, MigratedProbeOutcome::ProbeLost);
    }
    if eval_input.loss_window_elapsed && !eval_input.quic_timeout_due {
        assert_ne!(outcome, MigratedProbeOutcome::Pending);
    }

    let rtt_ms: u64 = kani::any();
    let max_rtt_ms: u64 = kani::any();
    let rttvar_ms: u64 = kani::any();
    let max_ack_delay_ms: u64 = kani::any();
    let window_ms = migrated_probe_loss_window_ms(rtt_ms, max_rtt_ms, rttvar_ms, max_ack_delay_ms);
    let expected_rttvar = rttvar_ms.saturating_mul(4).max(1);
    let expected_pto = rtt_ms
        .saturating_add(expected_rttvar)
        .saturating_add(max_ack_delay_ms);
    let expected_loss = rtt_ms.max(max_rtt_ms).saturating_mul(2).max(1);
    assert!(window_ms >= MIGRATED_PROBE_CONFIRM_FLOOR_MS);
    assert!(window_ms >= expected_pto);
    assert!(window_ms >= expected_loss);

    // Verify timer progress invariant: while before hard_deadline_us, advancing
    // recheck deadline always yields Some(t) strictly > now_us and <= hard_deadline_us.
    let now_us: u64 = kani::any();
    let next_recheck_us: u64 = kani::any();
    let hard_deadline_us: u64 = kani::any();
    let recheck_interval_us: u64 = kani::any();
    let advanced = advance_probe_recheck_deadline_us(
        now_us,
        next_recheck_us,
        hard_deadline_us,
        recheck_interval_us,
    );
    if now_us >= hard_deadline_us {
        assert_eq!(advanced, None);
    } else {
        let Some(next) = advanced else {
            panic!("unexpired probe timer must remain armed");
        };
        assert!(next > now_us);
        assert!(next <= hard_deadline_us);
    }
    let default_advanced = advance_probe_recheck_deadline_us(
        now_us,
        next_recheck_us,
        hard_deadline_us,
        MIGRATED_PROBE_RECHECK_US,
    );
    assert_eq!(default_advanced.is_some(), now_us < hard_deadline_us);
}

#[kani::proof]
fn udp_bind_request_classification() {
    use udp_bind_state::{HeaderBoolState, UdpRequestMode, UriTargetKind, classify_udp_request};

    let target_kind: u8 = kani::any();
    kani::assume(target_kind < 3);
    let target = match target_kind {
        0 => UriTargetKind::Invalid,
        1 => UriTargetKind::Wildcard,
        _ => UriTargetKind::Concrete(42u16),
    };
    let any_bool = || -> HeaderBoolState {
        match kani::any::<u8>() % 4 {
            0 => HeaderBoolState::Absent,
            1 => HeaderBoolState::True,
            2 => HeaderBoolState::False,
            _ => HeaderBoolState::Invalid,
        }
    };
    let connect_udp_bind = any_bool();
    let capsule_protocol = any_bool();
    let require_capsule_protocol: bool = kani::any();
    let enable_bind: bool = kani::any();

    let result = classify_udp_request(
        target,
        connect_udp_bind,
        capsule_protocol,
        require_capsule_protocol,
        enable_bind,
    );

    if (require_capsule_protocol && capsule_protocol != HeaderBoolState::True)
        || capsule_protocol == HeaderBoolState::Invalid
    {
        assert_eq!(result, Err(400));
        return;
    }
    if connect_udp_bind == HeaderBoolState::Invalid {
        let equivalent = classify_udp_request(
            match target_kind {
                0 => UriTargetKind::Invalid,
                1 => UriTargetKind::Wildcard,
                _ => UriTargetKind::Concrete(42u16),
            },
            HeaderBoolState::Absent,
            capsule_protocol,
            require_capsule_protocol,
            enable_bind,
        );
        assert_eq!(result, equivalent);
    }

    match target_kind {
        0 => assert_eq!(result, Err(400)),
        1 => {
            if connect_udp_bind != HeaderBoolState::True
                || capsule_protocol == HeaderBoolState::False
            {
                assert_eq!(result, Err(400));
            } else if !enable_bind {
                assert_eq!(result, Err(501));
            } else {
                assert_eq!(result, Ok(UdpRequestMode::BoundWildcard));
            }
        }
        _ => {
            if connect_udp_bind == HeaderBoolState::True {
                if capsule_protocol == HeaderBoolState::False {
                    assert_eq!(result, Err(400));
                } else if enable_bind {
                    assert_eq!(result, Ok(UdpRequestMode::BoundTarget(42)));
                } else {
                    assert_eq!(result, Ok(UdpRequestMode::Connected(42)));
                }
            } else {
                assert_eq!(result, Ok(UdpRequestMode::Connected(42)));
            }
        }
    }

    if !enable_bind {
        assert!(!matches!(
            result,
            Ok(UdpRequestMode::BoundWildcard | UdpRequestMode::BoundTarget(_))
        ));
    }
}

#[kani::proof]
fn udp_bind_family_selection_invariants() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use udp_bind_state::{BindFamilyError, BindSocketPlan, select_bind_families};

    let has_cfg_v4: bool = kani::any();
    let v4_octets: [u8; 4] = kani::any();
    let cfg_v4 = has_cfg_v4.then(|| Ipv4Addr::from(v4_octets));

    let has_cfg_v6: bool = kani::any();
    let v6_segments: [u16; 8] = kani::any();
    let cfg_v6 = has_cfg_v6.then(|| Ipv6Addr::from(v6_segments));

    let has_local_v4: bool = kani::any();
    let local_v4_octets: [u8; 4] = kani::any();
    let local_v4 = has_local_v4.then(|| Ipv4Addr::from(local_v4_octets));

    let has_local_v6: bool = kani::any();
    let local_v6_segments: [u16; 8] = kani::any();
    let local_v6 = has_local_v6.then(|| Ipv6Addr::from(local_v6_segments));

    let listener_is_v4: bool = kani::any();
    let listener_v4: [u8; 4] = kani::any();
    let listener_v6: [u16; 8] = kani::any();
    let listener_ip = if listener_is_v4 {
        IpAddr::V4(Ipv4Addr::from(listener_v4))
    } else {
        IpAddr::V6(Ipv6Addr::from(listener_v6))
    };

    let allow_v4: bool = kani::any();
    let allow_v6: bool = kani::any();

    let result = select_bind_families(
        cfg_v4,
        cfg_v6,
        local_v4,
        local_v6,
        listener_ip,
        allow_v4,
        allow_v6,
    );
    if !allow_v4 && !allow_v6 {
        assert_eq!(result, Err(BindFamilyError::PolicyDenied));
        return;
    }

    if let Ok(selected) = result {
        assert!(selected.ipv4.is_some() || selected.ipv6.is_some());
        if let Some(plan_v4) = selected.ipv4 {
            assert!(allow_v4);
            let adv = plan_v4.advertised();
            assert!(!adv.is_unspecified() && !adv.is_multicast());
            if has_cfg_v4 || has_cfg_v6 {
                assert_eq!(Some(adv), cfg_v4);
                match plan_v4 {
                    BindSocketPlan::StrictLocal(_) => {
                        panic!("unexpected StrictLocal with public override")
                    }
                    BindSocketPlan::ExplicitNat { local, advertised } => {
                        assert_eq!(Some(local), local_v4);
                        assert_eq!(advertised, adv);
                        assert!(!local.is_unspecified() && !local.is_multicast());
                    }
                    BindSocketPlan::PublicWithNatFallback {
                        advertised,
                        nat_fallback,
                    } => {
                        assert_eq!(advertised, adv);
                        if let Some(fb) = nat_fallback {
                            assert_eq!(IpAddr::V4(fb), listener_ip.to_canonical());
                            assert!(!fb.is_unspecified() && !fb.is_multicast());
                        }
                    }
                }
            } else {
                assert_eq!(plan_v4, BindSocketPlan::StrictLocal(adv));
                assert_eq!(IpAddr::V4(adv), listener_ip.to_canonical());
            }
        }
        if let Some(plan_v6) = selected.ipv6 {
            assert!(allow_v6);
            let adv = plan_v6.advertised();
            assert!(!adv.is_unspecified() && !adv.is_multicast() && adv.to_ipv4_mapped().is_none());
            if has_cfg_v4 || has_cfg_v6 {
                assert_eq!(Some(adv), cfg_v6);
                match plan_v6 {
                    BindSocketPlan::StrictLocal(_) => {
                        panic!("unexpected StrictLocal with public override")
                    }
                    BindSocketPlan::ExplicitNat { local, advertised } => {
                        assert_eq!(Some(local), local_v6);
                        assert_eq!(advertised, adv);
                        assert!(
                            !local.is_unspecified()
                                && !local.is_multicast()
                                && local.to_ipv4_mapped().is_none()
                        );
                    }
                    BindSocketPlan::PublicWithNatFallback {
                        advertised,
                        nat_fallback,
                    } => {
                        assert_eq!(advertised, adv);
                        if let Some(fb) = nat_fallback {
                            assert_eq!(IpAddr::V6(fb), listener_ip.to_canonical());
                            assert!(
                                !fb.is_unspecified()
                                    && !fb.is_multicast()
                                    && fb.to_ipv4_mapped().is_none()
                            );
                        }
                    }
                }
            } else {
                assert_eq!(plan_v6, BindSocketPlan::StrictLocal(adv));
                assert_eq!(IpAddr::V6(adv), listener_ip.to_canonical());
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn udp_bind_context_table_invariants() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use udp_bind_state::{
        ActiveContext, AssignInput, AssignStep, AssignTarget, ClientIdState, CloseOutcome,
        ContextEntry, EgressDecision, IngressDecision, evaluate_assign, evaluate_close,
        is_valid_unicast_udp_peer, resolve_egress_in, resolve_ingress_in,
        should_purge_native_datagram, should_purge_queued_capsule,
    };

    let peer_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 5000));
    let peer_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 5001));
    let peer_v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        5002,
        0,
        0,
    ));
    let mapped_v6 = Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped();

    // Phase 1: zero-heap assign/close/duplicate/mapped-v6/capacity evaluation.
    let has_c0: bool = kani::any();
    let max_contexts: usize = if kani::any() { 1 } else { 2 };
    let initial_c0 = has_c0.then_some(peer_a);
    let existing_active = if kani::any::<bool>() {
        [ContextEntry {
            id: 2,
            kind: ActiveContext::Uncompressed,
        }]
    } else {
        [ContextEntry {
            id: 2,
            kind: ActiveContext::Compressed(peer_b),
        }]
    };
    let active_len: usize = if kani::any::<bool>() { 0 } else { 1 };
    let seen_buf = [
        (2, ClientIdState::Active),
        (4, ClientIdState::ProxyRejected),
    ];
    let seen_len: usize = match kani::any::<u8>() % 3 {
        0 => 0,
        1 => 1,
        _ => 2,
    };

    let id1: u64 = kani::any();
    kani::assume(id1 <= 6);
    let target_kind: u8 = kani::any();
    let target1 = match target_kind % 4 {
        0 => AssignTarget::Uncompressed,
        1 => AssignTarget::V4(Ipv4Addr::new(192, 0, 2, 10), 5000),
        2 => AssignTarget::V4(Ipv4Addr::new(192, 0, 2, 11), 5001),
        _ => AssignTarget::V6(mapped_v6, 5000),
    };
    let policy1: bool = kani::any();
    let family1: bool = kani::any();
    let step = evaluate_assign(
        initial_c0,
        &existing_active[..active_len],
        &seen_buf[..seen_len],
        max_contexts,
        4,
        AssignInput {
            context_id: id1,
            target: target1,
        },
        |_| policy1,
        |_| family1,
    );
    if id1 == 0
        || !id1.is_multiple_of(2)
        || (seen_len >= 1 && id1 == 2)
        || (seen_len >= 2 && id1 == 4)
    {
        assert_eq!(step, AssignStep::AbortStream);
    }
    if target_kind % 4 == 3 {
        assert!(!matches!(step, AssignStep::Ack(_)));
    }
    if target_kind % 4 == 1
        && has_c0
        && id1 != 0
        && id1.is_multiple_of(2)
        && !(seen_len >= 1 && id1 == 2)
        && !(seen_len >= 2 && id1 == 4)
    {
        assert_eq!(step, AssignStep::AbortStream);
    }
    if active_len >= max_contexts && !matches!(step, AssignStep::AbortStream) {
        assert!(matches!(step, AssignStep::RejectCapacityOrFamily(_)));
    }

    let (close_outcome, close_idx) = evaluate_close(&seen_buf[..seen_len], id1);
    if id1 == 0 || !id1.is_multiple_of(2) {
        assert_eq!(close_outcome, CloseOutcome::AbortStream);
        assert!(close_idx.is_none());
    } else if seen_len >= 1 && id1 == 2 {
        assert_eq!(close_outcome, CloseOutcome::Closed);
        assert_eq!(close_idx, Some(0));
    } else if seen_len >= 2 && id1 == 4 {
        assert_eq!(close_outcome, CloseOutcome::AlreadyClosed);
        assert_eq!(close_idx, Some(1));
    } else {
        assert_eq!(close_outcome, CloseOutcome::AbortStream);
    }

    // Phase 2: zero-heap egress/ingress evaluation over bounded active slice.
    let active = [
        ContextEntry {
            id: 2,
            kind: ActiveContext::Uncompressed,
        },
        ContextEntry {
            id: 4,
            kind: ActiveContext::Compressed(peer_b),
        },
        ContextEntry {
            id: 6,
            kind: ActiveContext::Compressed(peer_v6),
        },
    ];
    let cid = match kani::any::<u8>() % 5 {
        0 => 0,
        1 => 2,
        2 => 4,
        3 => 6,
        _ => 8,
    };
    let payload_len: usize = kani::any();
    let max_udp_payload: usize = kani::any();
    kani::assume(payload_len <= 8 && max_udp_payload <= 8);
    let buf = [0u8; 8];
    let policy_ok: bool = kani::any();
    let family_ok: bool = kani::any();
    let is_mapped: bool = kani::any();
    let raw_peer = if is_mapped {
        SocketAddr::V6(SocketAddrV6::new(mapped_v6, 5000, 0, 0))
    } else {
        peer_b
    };

    let dec_egress = resolve_egress_in(
        initial_c0,
        &active,
        cid,
        &buf[..payload_len],
        max_udp_payload,
        |data| Some((raw_peer, data)),
        |_| policy_ok,
        |_| family_ok,
    );
    if cid == 0 && !has_c0 {
        assert_eq!(dec_egress, EgressDecision::AbortStream);
    } else if cid == 8 {
        assert_eq!(dec_egress, EgressDecision::DropUnknownContext);
    } else if payload_len > max_udp_payload {
        assert_eq!(dec_egress, EgressDecision::AbortStream);
    } else if cid == 2 && is_mapped {
        assert_eq!(dec_egress, EgressDecision::DropPolicy);
    } else if !policy_ok || !family_ok {
        assert_eq!(dec_egress, EgressDecision::DropPolicy);
    } else if let EgressDecision::Forward { peer, udp_payload } = dec_egress {
        assert!(is_valid_unicast_udp_peer(peer));
        assert!(udp_payload.len() <= max_udp_payload);
    }

    let ingress_peer = match kani::any::<u8>() % 3 {
        0 => peer_a,
        1 => peer_b,
        _ => peer_v6,
    };
    let ing = resolve_ingress_in(initial_c0, &active, ingress_peer, |_| policy_ok);
    if !policy_ok {
        assert_eq!(ing, IngressDecision::DropPolicy);
    } else if has_c0 && ingress_peer == peer_a {
        assert_eq!(ing, IngressDecision::ForwardCompressed { context_id: 0 });
    } else if ingress_peer == peer_b {
        assert_eq!(ing, IngressDecision::ForwardCompressed { context_id: 4 });
    } else if ingress_peer == peer_v6 {
        assert_eq!(ing, IngressDecision::ForwardCompressed { context_id: 6 });
    } else {
        assert_eq!(
            ing,
            IngressDecision::ForwardUncompressed {
                context_id: 2,
                peer: ingress_peer,
            }
        );
    }

    // All ASSIGN replies share the same HTTP/2 backpressure rule, even
    // rejections. Extra capacity must never revive a malformed assignment.
    use udp_bind_state::AssignOutcome;
    let reply_id: u64 = kani::any();
    let available: usize = kani::any();
    let outcome = match kani::any::<u8>() {
        0 => AssignOutcome::Ack(reply_id),
        1 => AssignOutcome::ClosePolicy(reply_id),
        2 => AssignOutcome::CloseCapacityOrFamily(reply_id),
        _ => AssignOutcome::AbortStream,
    };
    let action = outcome.with_reply_capacity(available);
    if available == 0 {
        assert_eq!(action, AssignOutcome::AbortStream);
    } else {
        assert_eq!(action, outcome);
    }

    // Phase 3: COMPRESSION_CLOSE queue purging never breaks partial front capsules,
    // control capsules, or sibling contexts/streams, while removing all unstarted closed entries.
    let index: usize = kani::any();
    let front_offset: usize = kani::any();
    let has_entry_cid: bool = kani::any();
    let entry_cid_val: u64 = kani::any();
    let closed_cid: u64 = kani::any();
    let entry_cid = has_entry_cid.then_some(entry_cid_val);
    let purge_cap = should_purge_queued_capsule(index, front_offset, entry_cid, closed_cid);
    if index == 0 && front_offset > 0 {
        assert!(!purge_cap);
    }
    if entry_cid != Some(closed_cid) {
        assert!(!purge_cap);
    }
    if !(index == 0 && front_offset > 0) && entry_cid == Some(closed_cid) {
        assert!(purge_cap);
    }

    let dgram_sid: u64 = kani::any();
    let dgram_cid: u64 = kani::any();
    let closed_sid: u64 = kani::any();
    assert_eq!(
        should_purge_native_datagram(dgram_sid, dgram_cid, closed_sid, closed_cid),
        dgram_sid == closed_sid && dgram_cid == closed_cid
    );
}

#[allow(dead_code)]
#[path = "../../../src/tunnel/resolver/cache_core.rs"]
mod dns_cache_core;

#[derive(Clone, Copy, Default)]
struct FixedCacheIndex2 {
    e0: Option<(u8, usize)>,
    e1: Option<(u8, usize)>,
}

impl dns_cache_core::CacheIndex<u8> for FixedCacheIndex2 {
    fn get_slot(&self, key: &u8) -> Option<usize> {
        if let Some((k, slot)) = self.e0
            && k == *key
        {
            return Some(slot);
        }
        if let Some((k, slot)) = self.e1
            && k == *key
        {
            return Some(slot);
        }
        None
    }

    fn insert_slot(&mut self, key: u8, slot: usize) -> Option<usize> {
        if let Some((k, s)) = &mut self.e0
            && *k == key
        {
            let old = *s;
            *s = slot;
            return Some(old);
        }
        if let Some((k, s)) = &mut self.e1
            && *k == key
        {
            let old = *s;
            *s = slot;
            return Some(old);
        }
        if self.e0.is_none() {
            self.e0 = Some((key, slot));
            return None;
        }
        if self.e1.is_none() {
            self.e1 = Some((key, slot));
            return None;
        }
        panic!("FixedCacheIndex2 capacity exceeded");
    }

    fn remove_slot(&mut self, key: &u8) -> Option<usize> {
        if let Some((k, s)) = self.e0
            && k == *key
        {
            self.e0 = None;
            return Some(s);
        }
        if let Some((k, s)) = self.e1
            && k == *key
        {
            self.e1 = None;
            return Some(s);
        }
        None
    }

    fn len_slots(&self) -> usize {
        usize::from(self.e0.is_some()) + usize::from(self.e1.is_some())
    }
}

impl dns_cache_core::CacheIndexBorrow<u8> for FixedCacheIndex2 {
    fn get_slot_borrowed<Q>(&self, key: &Q) -> Option<usize>
    where
        u8: std::borrow::Borrow<Q>,
        Q: ?Sized + Eq + std::hash::Hash,
    {
        if let Some((k, slot)) = self.e0
            && std::borrow::Borrow::<Q>::borrow(&k) == key
        {
            return Some(slot);
        }
        if let Some((k, slot)) = self.e1
            && std::borrow::Borrow::<Q>::borrow(&k) == key
        {
            return Some(slot);
        }
        None
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn dns_cache_ttl_clamping_and_zero_bypass() {
    use dns_cache_core::{
        HttpAge, apply_http_age_to_ttl, effective_negative_ttl_secs, effective_positive_ttl_secs,
        merge_http_age_header, normalize_ttl_secs, parse_http_age_value,
    };

    let has_ttl: bool = kani::any();
    let raw_ttl: u32 = kani::any();
    let wire_ttl = has_ttl.then_some(raw_ttl);
    let max_ttl: u64 = kani::any();

    // RFC 2181 §8: high-bit TTL normalizes to 0; low 31 bits are preserved.
    let norm_ttl = normalize_ttl_secs(raw_ttl);
    if (raw_ttl & 0x8000_0000) != 0 {
        assert_eq!(norm_ttl, 0);
    } else {
        assert_eq!(norm_ttl, raw_ttl);
    }

    // Both positive and negative TTL clamping treat missing, zero, and high-bit
    // TTLs as non-cacheable (no fallback to max_ttl when SOA/TTL is absent).
    let pos = effective_positive_ttl_secs(wire_ttl, max_ttl);
    let neg = effective_negative_ttl_secs(wire_ttl, max_ttl);
    assert_eq!(pos, neg);
    match (wire_ttl, max_ttl) {
        (None, _) | (_, 0) => {
            assert!(pos.is_none());
            assert!(neg.is_none());
        }
        (Some(ttl), cap) => {
            let norm = normalize_ttl_secs(ttl);
            if norm == 0 {
                assert!(pos.is_none());
                assert!(neg.is_none());
            } else {
                let eff = pos.expect("valid nonzero ttl must cache");
                assert!(eff >= 1 && eff <= cap && eff <= u64::from(norm));
                assert_eq!(eff, u64::from(norm).min(cap));
            }
        }
    }

    // RFC 8484 §5.1: apply DoH HTTP Age via saturating subtraction after RFC 2181
    // normalization and strictly before local ceiling clamping.
    let age_is_valid: bool = kani::any();
    let age_secs: u32 = kani::any();
    let age = if age_is_valid {
        HttpAge::Seconds(age_secs)
    } else {
        HttpAge::Invalid
    };
    let aged = apply_http_age_to_ttl(wire_ttl, age);
    let aged_pos = effective_positive_ttl_secs(aged, max_ttl);
    let aged_neg = effective_negative_ttl_secs(aged, max_ttl);
    assert_eq!(aged_pos, aged_neg);
    if !has_ttl || !age_is_valid {
        assert!(aged.is_none());
        assert!(aged_pos.is_none());
        assert!(aged_neg.is_none());
    } else {
        let remaining = norm_ttl.saturating_sub(age_secs);
        assert_eq!(aged, Some(remaining));
        if max_ttl == 0 || remaining == 0 {
            assert!(aged_pos.is_none());
        } else {
            assert_eq!(aged_pos, Some(u64::from(remaining).min(max_ttl)));
        }
    }

    // Concrete ordering witness: TTL=600, Age=250, cap=300 => 300; TTL=60, Age=60 => None.
    assert_eq!(
        effective_positive_ttl_secs(apply_http_age_to_ttl(Some(600), HttpAge::Seconds(250)), 300),
        Some(300)
    );
    assert_eq!(
        effective_negative_ttl_secs(apply_http_age_to_ttl(Some(60), HttpAge::Seconds(60)), 300),
        None
    );

    // Duplicate or non-UTF-8 Age headers fail closed to HttpAge::Invalid.
    assert_eq!(
        merge_http_age_header(Some(HttpAge::Seconds(1)), Some("2")),
        Some(HttpAge::Invalid)
    );
    assert_eq!(merge_http_age_header(None, None), Some(HttpAge::Invalid));

    // Bounded symbolic ASCII parsing (0..=3 bytes) plus u32 overflow boundaries.
    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 3);
    for &b in &buf[..len] {
        kani::assume(b.is_ascii());
    }
    if let Ok(text) = core::str::from_utf8(&buf[..len]) {
        let parsed = parse_http_age_value(text);
        let trimmed = text.trim_matches(|c| c == ' ' || c == '\t');
        let all_digits = !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit());
        if !all_digits {
            assert_eq!(parsed, HttpAge::Invalid);
        } else {
            assert!(matches!(parsed, HttpAge::Seconds(v) if v <= 999));
        }
    }
    assert_eq!(
        parse_http_age_value("4294967295"),
        HttpAge::Seconds(u32::MAX)
    );
    assert_eq!(parse_http_age_value("4294967296"), HttpAge::Invalid);
}

struct FixedSlotStore2<T> {
    s0: Option<T>,
    s1: Option<T>,
    len: usize,
}

impl<T> Default for FixedSlotStore2<T> {
    fn default() -> Self {
        Self {
            s0: None,
            s1: None,
            len: 0,
        }
    }
}

impl<T> dns_cache_core::SlotStore<T> for FixedSlotStore2<T> {
    fn len(&self) -> usize {
        self.len
    }

    fn get(&self, idx: usize) -> Option<&T> {
        match idx {
            0 => self.s0.as_ref(),
            1 => self.s1.as_ref(),
            _ => panic!("FixedSlotStore2 index out of bounds"),
        }
    }

    fn get_mut(&mut self, idx: usize) -> Option<&mut T> {
        match idx {
            0 => self.s0.as_mut(),
            1 => self.s1.as_mut(),
            _ => panic!("FixedSlotStore2 index out of bounds"),
        }
    }

    fn set(&mut self, idx: usize, value: Option<T>) {
        match idx {
            0 => self.s0 = value,
            1 => self.s1 = value,
            _ => panic!("FixedSlotStore2 index out of bounds"),
        }
    }

    fn take(&mut self, idx: usize) -> Option<T> {
        match idx {
            0 => self.s0.take(),
            1 => self.s1.take(),
            _ => panic!("FixedSlotStore2 index out of bounds"),
        }
    }

    fn push_empty(&mut self) -> usize {
        let idx = self.len;
        match idx {
            0 => self.s0 = None,
            1 => self.s1 = None,
            _ => panic!("FixedSlotStore2 capacity exceeded"),
        }
        self.len += 1;
        idx
    }
}

#[derive(Default)]
struct FixedFreeList2 {
    f0: usize,
    f1: usize,
    len: usize,
}

impl dns_cache_core::FreeList for FixedFreeList2 {
    fn push_free(&mut self, idx: usize) {
        match self.len {
            0 => self.f0 = idx,
            1 => self.f1 = idx,
            _ => panic!("FixedFreeList2 capacity exceeded"),
        }
        self.len += 1;
    }

    fn pop_free(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        match self.len {
            0 => Some(self.f0),
            1 => Some(self.f1),
            _ => unreachable!(),
        }
    }

    fn len_free(&self) -> usize {
        self.len
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn dns_cache_lru_bounds_and_expiry() {
    let max_entries: usize = kani::any();
    kani::assume(max_entries <= 2);
    let mut table = dns_cache_core::LruTable::<
        u8,
        u8,
        u8,
        FixedCacheIndex2,
        FixedSlotStore2<_>,
        FixedFreeList2,
    >::with_storage(
        max_entries,
        FixedCacheIndex2::default(),
        FixedSlotStore2::default(),
        FixedFreeList2::default(),
    );

    let mut now: u8 = 0;
    for _step in 0..3 {
        let delta: u8 = kani::any();
        kani::assume(delta <= 10);
        now = now.wrapping_add(delta);
        let is_insert: bool = kani::any();
        let key: u8 = kani::any();
        kani::assume(key < 3);
        if is_insert {
            let val: u8 = kani::any();
            let ttl: u8 = kani::any();
            kani::assume(ttl <= 10);
            let expires_at = now.wrapping_add(ttl);
            table.insert(key, val, expires_at, now);
            if max_entries == 0 {
                assert!(table.len() == 0);
            } else if ttl > 0 {
                assert!(table.get(&key, now) == Some(&val));
            } else {
                assert!(table.get(&key, now).is_none());
            }
        } else {
            let _ = table.get(&key, now);
        }
        assert!(table.len() <= table.max_entries());
    }
    table.check_invariants();
}

#[derive(Default)]
struct LruOracle2 {
    mru: Option<(u8, bool, u8)>,
    lru: Option<(u8, bool, u8)>,
}

impl LruOracle2 {
    fn len(&self) -> usize {
        usize::from(self.mru.is_some()) + usize::from(self.lru.is_some())
    }

    fn remove(&mut self, key: u8) -> bool {
        if let Some((k, _, _)) = self.mru
            && k == key
        {
            self.mru = self.lru.take();
            return true;
        }
        if let Some((k, _, _)) = self.lru
            && k == key
        {
            self.lru = None;
            return true;
        }
        false
    }

    fn get(&mut self, key: u8, now: u8) -> Option<bool> {
        if let Some((_, val, exp)) = self.mru.filter(|(k, _, _)| *k == key) {
            if now >= exp {
                self.mru = self.lru.take();
                return None;
            }
            return Some(val);
        }
        if let Some((k, val, exp)) = self.lru.filter(|(k, _, _)| *k == key) {
            if now >= exp {
                self.lru = None;
                return None;
            }
            self.lru = self.mru.take();
            self.mru = Some((k, val, exp));
            return Some(val);
        }
        None
    }

    fn insert(&mut self, cap: usize, key: u8, val: bool, exp: u8, now: u8) {
        if cap == 0 || exp <= now {
            self.remove(key);
            return;
        }
        self.remove(key);
        if cap == 1 {
            self.mru = Some((key, val, exp));
            self.lru = None;
        } else {
            self.lru = self.mru.take();
            self.mru = Some((key, val, exp));
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn dns_cache_lru_matches_reference_oracle() {
    let max_entries: usize = kani::any();
    kani::assume(max_entries <= 2);
    let mut table = dns_cache_core::LruTable::<
        u8,
        bool,
        u8,
        FixedCacheIndex2,
        FixedSlotStore2<_>,
        FixedFreeList2,
    >::with_storage(
        max_entries,
        FixedCacheIndex2::default(),
        FixedSlotStore2::default(),
        FixedFreeList2::default(),
    );
    let mut oracle = LruOracle2::default();
    let mut now: u8 = 0;

    for _step in 0..3 {
        let delta: u8 = kani::any();
        kani::assume(delta <= 3);
        now = now.wrapping_add(delta);
        let op: u8 = kani::any();
        kani::assume(op < 3);
        let key: u8 = kani::any();
        kani::assume(key < 3);

        match op {
            0 => {
                let val: bool = kani::any();
                let ttl: u8 = kani::any();
                kani::assume(ttl <= 3);
                let exp = now.wrapping_add(ttl);
                table.insert(key, val, exp, now);
                oracle.insert(max_entries, key, val, exp, now);
            }
            1 => {
                let actual = table.get_borrowed(&key, now).copied();
                let expected = oracle.get(key, now);
                assert!(actual == expected);
            }
            _ => {
                assert!(table.remove(&key) == oracle.remove(key));
            }
        }
        assert!(table.len() == oracle.len());
    }

    let probe: u8 = kani::any();
    kani::assume(probe < 3);
    assert!(table.get_borrowed(&probe, now).copied() == oracle.get(probe, now));
    table.check_invariants();
}

#[allow(dead_code)]
#[path = "../../../src/tunnel/resolver/doq_state.rs"]
mod doq_state;

#[kani::proof]
fn dns_cache_fast_path_and_dual_stack_consistency() {
    use dns_cache_core::{
        CacheFamilyOrder, CachedDualStackDecision, CachedFamilyState, resolve_cached_dual_stack,
    };
    use dns_strategy::{DualStackDecision, DualStackFamily, combine_dual_stack_decision};

    let order = match kani::any::<u8>() % 4 {
        0 => CacheFamilyOrder::Ipv6First,
        1 => CacheFamilyOrder::Ipv4First,
        2 => CacheFamilyOrder::Ipv4Only,
        _ => CacheFamilyOrder::Ipv6Only,
    };
    let sample = |tag: u8| match tag % 3 {
        0 => CachedFamilyState::Miss,
        1 => CachedFamilyState::Negative,
        _ => CachedFamilyState::Positive,
    };
    let v4 = sample(kani::any());
    let v6 = sample(kani::any());
    let decision = resolve_cached_dual_stack(order, v4, v6);

    let to_ds = |state: CachedFamilyState| match state {
        CachedFamilyState::Positive => DualStackFamily::Addresses,
        CachedFamilyState::Negative => DualStackFamily::Empty,
        CachedFamilyState::Miss => DualStackFamily::SnapshotIncomplete,
    };

    match order {
        CacheFamilyOrder::Ipv4Only => match v4 {
            CachedFamilyState::Miss => {
                assert!(decision == CachedDualStackDecision::CacheMiss);
            }
            CachedFamilyState::Negative => {
                assert!(decision == CachedDualStackDecision::AuthoritativeEmpty);
            }
            CachedFamilyState::Positive => {
                assert!(decision == CachedDualStackDecision::V4Only);
            }
        },
        CacheFamilyOrder::Ipv6Only => match v6 {
            CachedFamilyState::Miss => {
                assert!(decision == CachedDualStackDecision::CacheMiss);
            }
            CachedFamilyState::Negative => {
                assert!(decision == CachedDualStackDecision::AuthoritativeEmpty);
            }
            CachedFamilyState::Positive => {
                assert!(decision == CachedDualStackDecision::V6Only);
            }
        },
        CacheFamilyOrder::Ipv4First => {
            let ds = combine_dual_stack_decision(to_ds(v4), to_ds(v6));
            if v4 == CachedFamilyState::Miss || v6 == CachedFamilyState::Miss {
                assert!(decision == CachedDualStackDecision::CacheMiss);
                assert!(matches!(
                    ds,
                    DualStackDecision::FailFirst | DualStackDecision::FailSecond
                ));
            } else {
                assert!(ds == DualStackDecision::CombineBoth);
                match (v4, v6) {
                    (CachedFamilyState::Negative, CachedFamilyState::Negative) => {
                        assert!(decision == CachedDualStackDecision::AuthoritativeEmpty);
                    }
                    (CachedFamilyState::Positive, CachedFamilyState::Negative) => {
                        assert!(decision == CachedDualStackDecision::V4Only);
                    }
                    (CachedFamilyState::Negative, CachedFamilyState::Positive) => {
                        assert!(decision == CachedDualStackDecision::V6Only);
                    }
                    (CachedFamilyState::Positive, CachedFamilyState::Positive) => {
                        assert!(decision == CachedDualStackDecision::V4ThenV6);
                    }
                    _ => unreachable!(),
                }
            }
        }
        CacheFamilyOrder::Ipv6First => {
            let ds = combine_dual_stack_decision(to_ds(v6), to_ds(v4));
            if v4 == CachedFamilyState::Miss || v6 == CachedFamilyState::Miss {
                assert!(decision == CachedDualStackDecision::CacheMiss);
                assert!(matches!(
                    ds,
                    DualStackDecision::FailFirst | DualStackDecision::FailSecond
                ));
            } else {
                assert!(ds == DualStackDecision::CombineBoth);
                match (v6, v4) {
                    (CachedFamilyState::Negative, CachedFamilyState::Negative) => {
                        assert!(decision == CachedDualStackDecision::AuthoritativeEmpty);
                    }
                    (CachedFamilyState::Positive, CachedFamilyState::Negative) => {
                        assert!(decision == CachedDualStackDecision::V6Only);
                    }
                    (CachedFamilyState::Negative, CachedFamilyState::Positive) => {
                        assert!(decision == CachedDualStackDecision::V4Only);
                    }
                    (CachedFamilyState::Positive, CachedFamilyState::Positive) => {
                        assert!(decision == CachedDualStackDecision::V6ThenV4);
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    // DoQ queue-capacity bound invariant (pre-handshake cancellation & backpressure).
    let max_queued: usize = kani::any();
    kani::assume((1..=64).contains(&max_queued));
    let mut bounds = doq_state::DoqQueueBounds {
        queued: kani::any(),
        active: kani::any(),
        max_in_flight: max_queued,
        max_queued,
        rx_closed: kani::any(),
    };
    kani::assume(bounds.queued <= max_queued && bounds.active <= max_queued);
    for _ in 0..3 {
        let op: u8 = kani::any();
        match op % 4 {
            0 => {
                let was_allowed = !bounds.rx_closed && bounds.queued < bounds.max_queued;
                assert!(bounds.can_enqueue() == was_allowed);
                assert!(bounds.try_enqueue() == was_allowed);
            }
            1 => {
                let dropped: usize = kani::any();
                kani::assume(dropped <= bounds.queued);
                bounds.drop_cancelled(dropped);
            }
            2 => {
                let _ = bounds.activate_one();
            }
            _ => {
                bounds.rx_closed = true;
            }
        }
        assert!(bounds.queued <= bounds.max_queued);
        assert!(bounds.active <= bounds.max_in_flight);
    }

    // DoQ RFC 9250 §4.3.3 single-response boundary & FIN invariant.
    let buf_len: usize = kani::any();
    let declared_len: Option<u16> = kani::any();
    let fin: bool = kani::any();
    let frame_dec = doq_state::doq_classify_frame(buf_len, declared_len, fin);
    if buf_len > 2 + doq_state::MAX_DNS_FRAMED_PAYLOAD {
        assert!(matches!(
            frame_dec,
            doq_state::DoqFrameDecision::Error(doq_state::DoqFrameError::Oversized)
        ));
    } else if let Some(declared) = declared_len {
        let expected = declared as usize;
        if expected < doq_state::MIN_DNS_MESSAGE_BYTES {
            assert!(matches!(
                frame_dec,
                doq_state::DoqFrameDecision::Error(doq_state::DoqFrameError::TooShort)
            ));
        } else {
            let frame_len = 2 + expected;
            if buf_len > frame_len {
                assert!(matches!(
                    frame_dec,
                    doq_state::DoqFrameDecision::Error(doq_state::DoqFrameError::TrailingData)
                ));
            } else if buf_len == frame_len {
                if fin {
                    assert!(frame_dec == doq_state::DoqFrameDecision::Complete(expected));
                } else {
                    assert!(frame_dec == doq_state::DoqFrameDecision::NeedMore);
                }
            } else if fin {
                assert!(matches!(
                    frame_dec,
                    doq_state::DoqFrameDecision::Error(doq_state::DoqFrameError::Truncated)
                ));
            } else {
                assert!(frame_dec == doq_state::DoqFrameDecision::NeedMore);
            }
        }
    } else if fin {
        assert!(matches!(
            frame_dec,
            doq_state::DoqFrameDecision::Error(doq_state::DoqFrameError::Truncated)
        ));
    } else {
        assert!(frame_dec == doq_state::DoqFrameDecision::NeedMore);
    }
}

#[allow(dead_code)]
#[path = "../../../src/net/buf_tcp/core.rs"]
mod buf_tcp_core;
#[allow(dead_code)]
#[path = "../../../src/server/http2/flow_batch.rs"]
mod h2_flow_batch;
#[allow(dead_code)]
#[path = "../../../src/server/http2/udp_bind/batch_send.rs"]
mod udp_bind_batch_send;

struct FixedWriteBuf<const CAP: usize> {
    data: [u8; CAP],
    len: usize,
}

impl<const CAP: usize> buf_tcp_core::WriteBufferStorage<CAP> for FixedWriteBuf<CAP> {
    fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    fn len(&self) -> usize {
        self.len
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn compact_from(&mut self, pos: usize, remaining: usize) {
        let mut i = 0;
        while i < remaining {
            self.data[i] = self.data[pos + i];
            i += 1;
        }
        self.len = remaining;
    }

    fn extend_from_slice(&mut self, data: &[u8]) {
        let mut i = 0;
        while i < data.len() {
            self.data[self.len + i] = data[i];
            i += 1;
        }
        self.len += data.len();
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn h2_buf_tcp_write_conservation() {
    use buf_tcp_core::WriteBufferCore;

    const CAP: usize = 4;
    let mut core = WriteBufferCore::<CAP, FixedWriteBuf<CAP>>::with_storage(FixedWriteBuf {
        data: [0u8; CAP],
        len: 0,
    });
    let mut expected = [0u8; 9];
    let mut expected_len = 0usize;
    let mut flushed = [0u8; 9];
    let mut flushed_len = 0usize;

    // Phase 1: write 1..=4 symbolic bytes.
    let len1: usize = kani::any();
    kani::assume((1..=4).contains(&len1));
    let mut tmp1 = [0u8; 4];
    for i in 0..len1 {
        let b: u8 = kani::any();
        tmp1[i] = b;
        expected[i] = b;
    }
    expected_len += len1;
    assert!(core.append(&tmp1[..len1]));
    core.check_invariants();

    // Phase 2: partial or full flush (0..=len1 bytes).
    let take1: usize = kani::any();
    kani::assume(take1 <= len1);
    if take1 > 0 {
        let slice = &core.pending_slice()[..take1];
        for i in 0..take1 {
            flushed[i] = slice[i];
        }
        flushed_len += take1;
        core.advance_flushed(take1);
    }
    core.check_invariants();

    // Phase 3: write 1..=5 symbolic bytes (covers compaction, flush-before, and pass-through).
    let len2: usize = kani::any();
    kani::assume((1..=5).contains(&len2));
    let mut tmp2 = [0u8; 5];
    for i in 0..len2 {
        let b: u8 = kani::any();
        tmp2[i] = b;
        expected[expected_len + i] = b;
    }
    expected_len += len2;

    if core.needs_flush_before(len2) {
        let slice = core.pending_slice();
        let n = slice.len();
        for i in 0..n {
            flushed[flushed_len + i] = slice[i];
        }
        flushed_len += n;
        core.advance_flushed(n);
    }
    let saw_passthrough = core.can_passthrough(len2);
    let saw_compact;
    if saw_passthrough {
        for i in 0..len2 {
            flushed[flushed_len + i] = tmp2[i];
        }
        flushed_len += len2;
        saw_compact = false;
    } else {
        saw_compact = core.pos() > 0 && core.len() + len2 > CAP;
        assert!(core.append(&tmp2[..len2]));
    }
    core.check_invariants();

    // Phase 4: final flush drains every byte in order.
    let rem = core.pending_slice();
    let n = rem.len();
    for i in 0..n {
        flushed[flushed_len + i] = rem[i];
    }
    flushed_len += n;
    core.advance_flushed(n);
    assert!(core.buffered() == 0);
    assert!(flushed_len == expected_len);
    for i in 0..flushed_len {
        assert!(flushed[i] == expected[i]);
    }
    kani::cover!(saw_compact, "compaction triggered across partial flush");
    kani::cover!(saw_passthrough, "large empty write passed straight through");
}

#[kani::proof]
#[kani::unwind(6)]
fn h2_udp_bind_batch_close_purge_and_capacity() {
    use udp_bind_batch_send::BoundDatagramBatchCursor;

    let count: usize = kani::any();
    kani::assume((1..=3).contains(&count));
    let l0: usize = kani::any();
    let l1: usize = kani::any();
    let l2: usize = kani::any();
    kani::assume((1..=6).contains(&l0));
    kani::assume((1..=6).contains(&l1));
    kani::assume((1..=6).contains(&l2));
    let lens_all = [l0, l1, l2];
    let lens = &lens_all[..count];

    let mut boundaries = [0usize; 3];
    let mut total = 0usize;
    for i in 0..count {
        total += lens[i];
        boundaries[i] = total;
    }

    let mut cursor = BoundDatagramBatchCursor::new(total);
    let mut active = true;
    let mut sent = 0usize;
    let mut close_at: Option<usize> = None;
    let mut saw_boundary_purge = false;
    let mut saw_mid_capsule_truncate = false;

    for _step in 0..4 {
        if cursor.remaining_bytes() == 0 {
            break;
        }
        let _ = cursor.next_reservation();
        if active && kani::any::<bool>() {
            active = false;
            close_at = Some(sent);
        }
        let cap: usize = kani::any();
        kani::assume((1..=20).contains(&cap));
        let was_mid_capsule = cursor.in_capsule_remaining() > 0;
        let decision = cursor.on_capacity(lens, cap, active);
        if decision.purge_early {
            assert!(!active);
            assert!(decision.send_len == 0);
            assert!(decision.release_reservation_to == Some(0));
            saw_boundary_purge = true;
            break;
        }
        if !active && was_mid_capsule && decision.truncate_to.is_some() {
            saw_mid_capsule_truncate = true;
        }
        assert!(decision.send_len <= cap);
        sent += decision.send_len;
    }

    if cursor.remaining_bytes() == 0 {
        assert!(cursor.reserved_capacity() == 0);
        let mut on_boundary = sent == 0;
        for i in 0..count {
            if sent == boundaries[i] {
                on_boundary = true;
            }
        }
        assert!(on_boundary);
        if let Some(at_close) = close_at {
            let mut expected = if at_close == 0 { 0 } else { total };
            if at_close > 0 {
                for i in 0..count {
                    if boundaries[i] >= at_close {
                        expected = boundaries[i];
                        break;
                    }
                }
            }
            assert!(sent == expected);
        } else {
            assert!(sent == total);
        }
    }
    kani::cover!(
        saw_boundary_purge,
        "close at capsule boundary purges unstarted capsules"
    );
    kani::cover!(
        saw_mid_capsule_truncate,
        "close mid-capsule finishes started capsule and drops tail"
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn h2_flow_control_release_conservation() {
    use h2_flow_batch::FlowReleaseAccumulator;

    let threshold: usize = kani::any();
    kani::assume((1..=16).contains(&threshold));
    let mut acc = FlowReleaseAccumulator::new(threshold);
    let mut oracle_recorded = 0usize;
    let mut oracle_released = 0usize;

    for _step in 0..4 {
        let op: u8 = kani::any();
        match op % 4 {
            0 => {
                let n: usize = kani::any();
                kani::assume(n <= 16);
                acc.record(n);
                oracle_recorded += n;
            }
            1 => {
                if let Some(grant) = acc.take_all() {
                    oracle_released += grant;
                }
                assert!(acc.unreleased() == 0);
            }
            2 => {
                let saw_pending: bool = kani::any();
                if let Some(grant) = acc.take_after_batch(saw_pending, false) {
                    oracle_released += grant;
                }
                if saw_pending {
                    assert!(acc.unreleased() == 0);
                }
            }
            _ => {
                if let Some(grant) = acc.take_after_batch(false, true) {
                    oracle_released += grant;
                }
                assert!(acc.unreleased() == 0);
                assert!(oracle_released == oracle_recorded);
            }
        }
        assert!(acc.total_recorded() == oracle_recorded);
        assert!(acc.total_released() == oracle_released);
        assert!(acc.total_released() + acc.unreleased() == acc.total_recorded());
    }
    if let Some(grant) = acc.take_all() {
        oracle_released += grant;
    }
    assert!(acc.unreleased() == 0);
    assert!(oracle_released == oracle_recorded);

    // Partial vectored writes inside one batch must refresh activity on every
    // non-zero progress step via the exact production `on_partial_write` method.
    let idle_timeout_ms: u64 = kani::any();
    kani::assume((1..=10_000).contains(&idle_timeout_ms));
    let mut last_activity_ms: u64 = 0;
    let mut now_ms: u64 = 0;
    for _step in 0..3 {
        let gap_ms: u64 = kani::any();
        kani::assume(gap_ms < idle_timeout_ms);
        let written: usize = kani::any();
        kani::assume((1..=16).contains(&written));
        now_ms += gap_ms;
        assert!(now_ms - last_activity_ms < idle_timeout_ms);
        oracle_recorded += written;
        if let Some(grant) = acc.on_partial_write(written, || {
            last_activity_ms = now_ms;
        }) {
            oracle_released += grant;
        }
        assert!(last_activity_ms == now_ms);
        assert!(acc.total_recorded() == oracle_recorded);
        assert!(acc.total_released() == oracle_released);
        assert!(acc.total_released() + acc.unreleased() == acc.total_recorded());
    }
    let mut touched_zero = false;
    assert!(
        acc.on_partial_write(0, || {
            touched_zero = true;
        })
        .is_none()
    );
    assert!(!touched_zero);
}
