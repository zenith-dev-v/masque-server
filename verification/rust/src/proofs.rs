//! Kani compiles the same private modules used by the server.

#[path = "../../../src/policy/intervals.rs"]
mod intervals;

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
#[kani::unwind(4)]
fn uring_send_pool_slot_conservation() {
    use uring_state::SendPoolBookkeeping;

    let mut pool = SendPoolBookkeeping::new(2);
    let mut retry_scratch = [0u16; 2];
    pool.check_invariants();

    // Phase 1: exercise staging, active GSO aggregation, disjoint split-copy,
    // submission, and staged release.
    let s0 = pool.acquire_staged().expect("slot 0 available");
    assert_eq!(pool.replace_active(Some(s0)), None);
    let mode: u8 = kani::any();
    kani::assume(mode < 3);
    match mode {
        0 => {
            let s1 = pool.acquire_staged().expect("slot 1 available");
            let next_active = if kani::any() { Some(s1) } else { None };
            let prev = pool.replace_active(next_active).expect("s0 active");
            pool.submit_staged(prev);
            if next_active.is_none() {
                if kani::any() {
                    pool.release_staged(s1);
                } else {
                    pool.submit_staged(s1);
                }
            }
        }
        1 => {
            let prev = pool.take_active().expect("s0 active");
            if kani::any() {
                pool.release_staged(prev);
            } else {
                pool.submit_staged(prev);
            }
            if kani::any() {
                let s1 = pool.acquire_staged().expect("free slot");
                pool.submit_staged(s1);
            }
        }
        _ => {
            let s1 = pool.acquire_staged().expect("slot 1 available");
            pool.submit_staged(s1);
        }
    }
    pool.check_invariants();

    // Phase 2: exercise CQE completion (including duplicate CQE rejection),
    // WouldBlock deferral, and pending-retry drain.
    let probe_id: u16 = kani::any();
    kani::assume(probe_id < 3);
    let was_in_flight = pool.is_in_flight(probe_id);
    if kani::any() {
        assert_eq!(pool.complete_in_flight(probe_id), was_in_flight);
        assert!(!pool.complete_in_flight(probe_id));
    } else {
        assert_eq!(pool.defer_would_block(probe_id), was_in_flight);
        pool.check_invariants();
        let count = pool.drain_pending_retries_into(&mut retry_scratch);
        for i in 0..2 {
            if i < count {
                let id = retry_scratch[i];
                if kani::any() {
                    pool.release_pending_retry(id);
                } else {
                    pool.resubmit_pending_retry(id);
                }
            }
        }
    }
    pool.check_invariants();
    assert!(pool.free_len() + pool.in_flight_count() <= 2);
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
#[kani::unwind(4)]
fn udp_stage_retention() {
    use udp_stage::*;
    let capacity: usize = kani::any();
    kani::assume((1..=8192).contains(&capacity));
    let mut stage = Vec::with_capacity(capacity);
    stage.push(if kani::any() {
        StagedDatagram::Chunk { start: 0, end: 1 }
    } else {
        StagedDatagram::Owned {
            data: vec![0],
            offset: 0,
        }
    });
    let before = stage.capacity();
    recycle_stage(&mut stage);
    assert!(stage.is_empty());
    assert!(stage.capacity() <= RETAINED_DATAGRAMS);
    if before <= RETAINED_DATAGRAMS {
        assert_eq!(stage.capacity(), before);
    }
}
