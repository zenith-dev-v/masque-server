//! Linux `io_uring` backend for HTTP/3 shard event loops.
//!
//! Uses a kernel-provided buffer ring (`PBUF_RING`) with multishot `recvmsg`
//! (`RecvMsgMulti`) for QUIC packet ingress, pinned slot pools for asynchronous
//! QUIC and target-UDP `send`/`sendmsg` (with UDP GSO where enabled),
//! nanosecond `SubmitArgs::timespec` timeouts, and an `eventfd` wake bridge for
//! background Tokio tasks. Falls back cleanly to the portable Tokio loop on any
//! unsupported kernel or setup failure.

use std::io;
use std::mem::{ManuallyDrop, size_of};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::sync::atomic::{self as atomics, AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use io_uring::types::{self, BufRingEntry, SubmitArgs, Timespec};
use io_uring::{IoUring, Probe, cqueue, opcode};
use tracing::{debug, warn};

use super::quic::{self, ControlBuffer, MAX_BATCH_PACKETS, MAX_DATAGRAM_SIZE, UDP_MAX_GSO_PAYLOAD};
use super::target_udp::{self, TARGET_BATCH_SIZE, UDP_MIN_GSO_SEGMENT_SIZE};
use crate::metrics::ShardMetrics;

mod state;
mod wake_state;

use state::{
    RingRequests, SendPoolBookkeeping, TAG_CANCEL, TAG_MASK, TAG_QUIC_RECV, TAG_QUIC_SEND,
    TAG_QUIC_WRITABLE, TAG_TARGET_RECV, TAG_TARGET_SEND, TAG_WAKE_POLL, TargetCancelAction,
    TargetCqeAction, TargetCqeKind, TargetRecvPolicy, TargetRecvTable, TargetRecvToken,
    buf_ring_layout, buf_ring_recycle_index, buf_ring_slot_range, decode_slot_user_data,
    decode_target_recv_user_data, encode_slot_user_data, encode_target_recv_user_data,
    quic_recv_ring_params, target_recv_slot_stride,
};
use wake_state::WakeState;

const URING_SQ_ENTRIES: u32 = 1024;
const URING_CQ_ENTRIES: u32 = 2048;
const QUIC_RECV_BGID: u16 = 0;
const TARGET_RECV_BGID: u16 = 1;
const TARGET_RECV_RING_ENTRIES: u16 = 512;
const QUIC_SEND_SLOTS_GSO: usize = 64;
const QUIC_SEND_SLOTS_PLAIN: usize = 512;
const TARGET_SEND_SLOTS: usize = 512;
const QUIC_FIXED_FD: u32 = 0;
const WAKE_FIXED_FD: u32 = 1;
// 64 bytes fits both UDP_GRO (CMSG_SPACE(u16) = 24 B) and SO_RXQ_OVFL
// (CMSG_SPACE(u32) = 24 B) on 64-bit Linux without triggering MSG_CTRUNC.
const RECV_CONTROL_WORDS: usize = 8;

/// Lock-free `eventfd` wakeup bridge pairing a Tokio worker/channel producer
/// with a blocking `io_uring` shard event loop via Dekker synchronization.
pub(crate) struct ShardWake {
    fd: OwnedFd,
    state: WakeState,
}

impl ShardWake {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: `eventfd` initializes a fresh nonblocking kernel descriptor
        // owned exclusively by the returned `OwnedFd`.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid non-negative file descriptor just returned by `eventfd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd,
            state: WakeState::new(),
        })
    }

    #[inline]
    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Arm the sleeping bit before the shard re-checks cross-thread queues.
    #[inline]
    pub(crate) fn enter_sleep(&self) {
        self.state.enter_sleep();
    }

    /// Clear the sleeping bit after waking or aborting sleep before wait.
    #[inline]
    pub(crate) fn leave_sleep(&self) {
        self.state.leave_sleep();
    }

    /// Notify the shard thread if it is entering or inside `submit_and_wait`.
    #[inline]
    pub(crate) fn notify(&self) {
        if self.state.should_notify() {
            self.write_eventfd();
        }
    }

    /// Unconditionally wake the shard (used during shutdown or cancellation).
    pub(crate) fn wake_always(&self) {
        self.state.mark_awake();
        self.write_eventfd();
    }

    /// Drain pending counter notifications from the `eventfd`.
    ///
    /// Non-semaphore `eventfd` resets the counter to zero on the first
    /// successful read, so retrying is only needed on `EINTR`.
    pub(crate) fn drain(&self) {
        let mut value = 0u64;
        loop {
            // SAFETY: `self.fd` is a valid open `eventfd` and `value` is a
            // writable 8-byte stack slot that does not outlive this syscall.
            let count = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    (&mut value as *mut u64).cast(),
                    size_of::<u64>(),
                )
            };
            if count < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }

    fn write_eventfd(&self) {
        let value = 1u64;
        loop {
            // SAFETY: `self.fd` is a valid open `eventfd` and `value` is an
            // initialized 8-byte integer readable for this nonblocking write.
            let count = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    (&value as *const u64).cast(),
                    size_of::<u64>(),
                )
            };
            if count < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
}

/// Page-aligned kernel-provided buffer ring backing multishot QUIC receives.
struct ProvidedBufRing {
    ring_ptr: NonNull<BufRingEntry>,
    ring_mmap_len: usize,
    ring_entries: u16,
    slot_stride: usize,
    storage: Box<[u8]>,
    local_tail: u16,
    dirty: bool,
}

// SAFETY: `ProvidedBufRing` is owned exclusively by its single shard thread;
// `ring_ptr` points to a private anonymous mmap freed once in `Drop`.
unsafe impl Send for ProvidedBufRing {}

impl ProvidedBufRing {
    fn new(ring_entries: u16, slot_stride: usize) -> io::Result<Self> {
        debug_assert!(ring_entries.is_power_of_two());
        debug_assert!(slot_stride > 0);

        // SAFETY: `_SC_PAGESIZE` is a read-only POSIX query.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(page_size)
            .ok()
            .filter(|p| p.is_power_of_two() && *p >= 4096)
            .unwrap_or(4096);
        let layout = buf_ring_layout(
            ring_entries,
            slot_stride,
            page_size,
            size_of::<BufRingEntry>(),
        )
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "buf ring size overflow"))?;
        let mut storage = vec![0u8; layout.total_bytes].into_boxed_slice();
        let ring_mmap_len = layout.ring_mmap_len;

        // SAFETY: Anonymous private mapping with zeroed readable/writable memory;
        // checked for `MAP_FAILED` immediately below and unmapped in `Drop`.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ring_mmap_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(ring_ptr) = NonNull::new(mapped.cast::<BufRingEntry>()) else {
            return Err(io::Error::other("mmap returned null for buf ring"));
        };

        for bid in 0..ring_entries {
            let (offset, _) =
                buf_ring_slot_range(ring_entries, slot_stride, bid).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "buf ring slot overflow")
                })?;
            let (idx, _) = buf_ring_recycle_index(ring_entries, bid);
            let addr = storage[offset..].as_mut_ptr() as u64;
            // SAFETY: `idx < ring_entries` is inside the mapped `BufRingEntry`
            // array, and `addr` points inside the pinned heap-allocated `storage`
            // for `slot_stride` bytes.
            unsafe {
                let entry = &mut *ring_ptr.as_ptr().add(idx);
                entry.set_addr(addr);
                entry.set_len(slot_stride as u32);
                entry.set_bid(bid);
            }
        }
        // SAFETY: All `ring_entries` descriptors before `ring_entries` are fully
        // initialized and `ring_ptr` is page-aligned.
        unsafe { BufRingEntry::publish_tail(ring_ptr.as_ptr(), ring_entries) };

        Ok(Self {
            ring_ptr,
            ring_mmap_len,
            ring_entries,
            slot_stride,
            storage,
            local_tail: ring_entries,
            dirty: false,
        })
    }

    #[inline]
    fn slot_mut(&mut self, bid: u16) -> Option<&mut [u8]> {
        let (start, end) = buf_ring_slot_range(self.ring_entries, self.slot_stride, bid)?;
        Some(&mut self.storage[start..end])
    }

    #[inline]
    fn recycle(&mut self, bid: u16) {
        let Some((offset, _)) = buf_ring_slot_range(self.ring_entries, self.slot_stride, bid)
        else {
            return;
        };
        let (idx, next_tail) = buf_ring_recycle_index(self.ring_entries, self.local_tail);
        let addr = self.storage[offset..].as_mut_ptr() as u64;
        // SAFETY: `idx < self.ring_entries` is within the mapped ring array and
        // `addr` points into `self.storage` after the slot has finished processing.
        unsafe {
            let entry = &mut *self.ring_ptr.as_ptr().add(idx);
            entry.set_addr(addr);
            entry.set_len(self.slot_stride as u32);
            entry.set_bid(bid);
        }
        self.local_tail = next_tail;
        self.dirty = true;
    }

    #[inline]
    fn publish(&mut self) {
        if self.dirty {
            // SAFETY: Every ring entry prior to `self.local_tail` was written
            // with a valid, idle slice of `self.storage`.
            unsafe { BufRingEntry::publish_tail(self.ring_ptr.as_ptr(), self.local_tail) };
            self.dirty = false;
        }
    }
}

impl Drop for ProvidedBufRing {
    fn drop(&mut self) {
        // SAFETY: `self.ring_ptr` came from `libc::mmap` with length
        // `self.ring_mmap_len` and `ShardUring::drop` unregisters the ring from
        // the kernel before dropping `ProvidedBufRing`.
        unsafe {
            libc::munmap(self.ring_ptr.as_ptr().cast(), self.ring_mmap_len);
        }
    }
}

struct QuicSendSlot {
    data: Vec<u8>,
    len: usize,
    segment_size: usize,
    segments: usize,
    shared: bool,
    from: SocketAddr,
    to: SocketAddr,
    raw_addr: libc::sockaddr_storage,
    iov: libc::iovec,
    control: ControlBuffer,
    hdr: libc::msghdr,
}

impl QuicSendSlot {
    fn empty() -> Self {
        // SAFETY: Zero is a valid empty initial state for `sockaddr_storage`,
        // `iovec`, and `msghdr`; every field used by `sendmsg` is written before submission.
        unsafe {
            Self {
                data: Vec::new(),
                len: 0,
                segment_size: 0,
                segments: 0,
                shared: false,
                from: SocketAddr::from(([0, 0, 0, 0], 0)),
                to: SocketAddr::from(([0, 0, 0, 0], 0)),
                raw_addr: std::mem::zeroed(),
                iov: std::mem::zeroed(),
                control: ControlBuffer::default(),
                hdr: std::mem::zeroed(),
            }
        }
    }

    fn ensure_len(&mut self, needed: usize) {
        if self.data.len() < needed {
            if self.data.capacity() < needed {
                self.data.reserve_exact(needed - self.data.len());
            }
            self.data.resize(needed, 0);
        }
    }

    fn reset(&mut self, packet: &[u8], info: quiche::SendInfo, shared: bool) {
        self.ensure_len(packet.len());
        self.data[..packet.len()].copy_from_slice(packet);
        self.len = packet.len();
        self.segment_size = packet.len();
        self.segments = 1;
        self.shared = shared;
        self.from = info.from;
        self.to = info.to;
    }

    fn can_append(
        &self,
        packet_len: usize,
        info: quiche::SendInfo,
        aggregate_limit: usize,
        shared: bool,
    ) -> bool {
        self.shared == shared
            && self.segment_size > 0
            && packet_len > 0
            && self.segments < MAX_BATCH_PACKETS
            && self.from == info.from
            && self.to == info.to
            && self.len.is_multiple_of(self.segment_size)
            && packet_len <= self.segment_size
            && self.len + packet_len <= aggregate_limit
    }

    fn send_individually(&self, std_socket: &std::net::UdpSocket, metrics: &ShardMetrics) {
        let mut sent_segs = 0usize;
        let mut sent_bytes = 0usize;
        for seg in self.data[..self.len].chunks(self.segment_size.max(1)) {
            match std_socket.send_to(seg, self.to) {
                Ok(n) if n == seg.len() => {
                    sent_segs += 1;
                    sent_bytes += n;
                }
                Ok(_) | Err(_) => break,
            }
        }
        if sent_segs > 0 {
            metrics.record_send_batch(sent_segs, sent_bytes);
        }
    }

    fn prepare_sqe(
        &mut self,
        slot_id: u16,
        quic_fd: RawFd,
        fixed_quic: bool,
        enable_gso: bool,
    ) -> io_uring::squeue::Entry {
        let (addr, addr_len) = quic::socket_addr_to_raw(self.to);
        self.raw_addr = addr;
        self.iov = libc::iovec {
            iov_base: self.data.as_ptr().cast_mut().cast(),
            iov_len: self.len,
        };
        let (control, control_len) = if enable_gso && self.segments > 1 {
            let len = self.control.set_udp_segment(self.segment_size as u16);
            (self.control.as_mut_ptr().cast(), len)
        } else {
            (ptr::null_mut(), 0usize)
        };
        // SAFETY: Zero initializes private/padding fields; all used pointers
        // and lengths are populated immediately below and point into `self`.
        self.hdr = unsafe { std::mem::zeroed() };
        self.hdr.msg_name = (&mut self.raw_addr as *mut libc::sockaddr_storage).cast();
        self.hdr.msg_namelen = addr_len;
        self.hdr.msg_iov = &mut self.iov;
        self.hdr.msg_iovlen = 1;
        self.hdr.msg_control = control;
        #[cfg(target_env = "musl")]
        {
            self.hdr.msg_controllen = control_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            self.hdr.msg_controllen = control_len;
        }
        self.hdr.msg_flags = 0;

        let sqe = if fixed_quic {
            opcode::SendMsg::new(types::Fixed(QUIC_FIXED_FD), &self.hdr)
        } else {
            opcode::SendMsg::new(types::Fd(quic_fd), &self.hdr)
        };
        sqe.flags(libc::MSG_DONTWAIT as u32)
            .build()
            .user_data(encode_slot_user_data(TAG_QUIC_SEND, slot_id))
    }
}

struct QuicSendPool {
    slots: ManuallyDrop<Box<[QuicSendSlot]>>,
    bookkeeping: SendPoolBookkeeping,
    active_group_locked: bool,
    retry_scratch: Box<[u16]>,
    writable_armed: bool,
}

impl QuicSendPool {
    fn new(udp_gso: bool) -> Self {
        let slot_count = if udp_gso {
            QUIC_SEND_SLOTS_GSO
        } else {
            QUIC_SEND_SLOTS_PLAIN
        };
        let slots = (0..slot_count)
            .map(|_| QuicSendSlot::empty())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots: ManuallyDrop::new(slots),
            bookkeeping: SendPoolBookkeeping::new(slot_count),
            active_group_locked: false,
            retry_scratch: vec![0u16; slot_count].into_boxed_slice(),
            writable_armed: false,
        }
    }
}

struct TargetSendSlot {
    socket: Option<Arc<std::net::UdpSocket>>,
    conn_index: u64,
    stream_id: u64,
    payloads: [Option<Bytes>; TARGET_BATCH_SIZE],
    iovecs: [libc::iovec; TARGET_BATCH_SIZE],
    control: ControlBuffer,
    hdr: libc::msghdr,
    used_len: usize,
    segments: usize,
    segment_size: usize,
}

impl TargetSendSlot {
    fn empty() -> Self {
        // SAFETY: Zero is a valid empty initial state for `iovec` and `msghdr`;
        // every field used by `send`/`sendmsg` is written before submission.
        unsafe {
            Self {
                socket: None,
                conn_index: 0,
                stream_id: 0,
                payloads: [const { None }; TARGET_BATCH_SIZE],
                iovecs: [std::mem::zeroed(); TARGET_BATCH_SIZE],
                control: ControlBuffer::default(),
                hdr: std::mem::zeroed(),
                used_len: 0,
                segments: 0,
                segment_size: 0,
            }
        }
    }

    fn release(&mut self) {
        self.socket = None;
        for slot in &mut self.payloads[..self.segments] {
            *slot = None;
        }
        self.segments = 0;
        self.used_len = 0;
        self.segment_size = 0;
    }
}

struct TargetSendPool {
    slots: ManuallyDrop<Box<[TargetSendSlot]>>,
    bookkeeping: SendPoolBookkeeping,
}

impl TargetSendPool {
    fn new() -> Self {
        let slots = (0..TARGET_SEND_SLOTS)
            .map(|_| TargetSendSlot::empty())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            slots: ManuallyDrop::new(slots),
            bookkeeping: SendPoolBookkeeping::new(TARGET_SEND_SLOTS),
        }
    }
}

/// Completed QUIC packet extracted from `ProvidedBufRing`.
pub(crate) struct UringRecvPacket<'a> {
    pub(crate) from: SocketAddr,
    slot: &'a mut [u8],
    payload_start: usize,
    payload_end: usize,
    segment_size: usize,
}

impl<'a> UringRecvPacket<'a> {
    pub(crate) fn for_each_segment_mut(self, mut visit: impl FnMut(&mut [u8], SocketAddr)) {
        let payload = &mut self.slot[self.payload_start..self.payload_end];
        let seg_size = match self.segment_size {
            1..=MAX_DATAGRAM_SIZE => self.segment_size.min(payload.len()),
            _ => payload.len(),
        };
        for packet in payload.chunks_mut(seg_size) {
            visit(packet, self.from);
        }
    }
}

/// Event delivered for a connected target UDP socket registered on `ShardUring`.
pub(crate) enum TargetRecvEvent<'a> {
    Payload(&'a [u8]),
    Oversize,
    Error(io::Error),
}

/// Receive-budget policy passed to `ShardUring::drain_completions`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvBudget {
    /// Deliver up to this many logical packets/datagrams and defer excess CQEs.
    /// A zero limit discards instead of deferring forever.
    Bounded(usize),
    /// Discard and recycle incoming receive CQEs without deferring or re-arming.
    Discard,
}

impl RecvBudget {
    #[inline]
    fn is_discard(self) -> bool {
        matches!(self, Self::Discard | Self::Bounded(0))
    }

    #[inline]
    fn target_policy(self, delivered: usize) -> TargetRecvPolicy {
        match self {
            Self::Discard | Self::Bounded(0) => TargetRecvPolicy::Discard,
            Self::Bounded(limit) => {
                if delivered >= limit {
                    TargetRecvPolicy::Defer
                } else {
                    TargetRecvPolicy::Deliver
                }
            }
        }
    }
}

/// Completion event emitted by `ShardUring::drain_completions`.
pub(crate) enum ShardUringEvent<'a> {
    QuicRecv(UringRecvPacket<'a>),
    TargetRecv {
        conn_index: u64,
        stream_id: u64,
        header: crate::datagram::DatagramHeader,
        event: TargetRecvEvent<'a>,
    },
    TargetGsoDisable {
        conn_index: u64,
        stream_id: u64,
    },
}

struct TargetRecvCancelQueue {
    has_pending: AtomicBool,
    tokens: Mutex<Vec<TargetRecvToken>>,
}

impl TargetRecvCancelQueue {
    fn new() -> Self {
        Self {
            has_pending: AtomicBool::new(false),
            tokens: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, token: TargetRecvToken) {
        let mut guard = self
            .tokens
            .lock()
            .expect("target recv cancel queue poisoned");
        guard.push(token);
        self.has_pending.store(true, Ordering::Release);
    }

    fn drain_into(&self, out: &mut Vec<TargetRecvToken>) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self
            .tokens
            .lock()
            .expect("target recv cancel queue poisoned");
        out.append(&mut *guard);
        self.has_pending.store(false, Ordering::Release);
    }
}

/// Releases a target UDP socket's `io_uring` receive registration on drop.
pub(crate) struct TargetRecvCancelGuard {
    token: TargetRecvToken,
    queue: Arc<TargetRecvCancelQueue>,
}

impl Drop for TargetRecvCancelGuard {
    fn drop(&mut self) {
        self.queue.push(self.token);
    }
}

struct TargetRecvMeta {
    socket: Arc<std::net::UdpSocket>,
    conn_index: u64,
    stream_id: u64,
    header: crate::datagram::DatagramHeader,
}

/// Owns the per-shard `io_uring` instance and all kernel-referenced pinned
/// storage. `Drop` releases that storage only after observing request
/// retirement and unregistering the buffer rings.
pub(crate) struct ShardUring {
    ring: IoUring,
    recv_ring: ManuallyDrop<ProvidedBufRing>,
    recv_hdr: ManuallyDrop<Box<libc::msghdr>>,
    target_recv_ring: ManuallyDrop<ProvidedBufRing>,
    target_recv_hdr: ManuallyDrop<Box<libc::msghdr>>,
    target_max_datagram_size: usize,
    target_recvs: TargetRecvTable<TargetRecvMeta>,
    target_recv_rearm: Vec<TargetRecvToken>,
    target_recv_cancel_queue: Arc<TargetRecvCancelQueue>,
    target_recv_cancel_scratch: Vec<TargetRecvToken>,
    quic_send: QuicSendPool,
    target_send: TargetSendPool,
    deferred_cqes: Vec<cqueue::Entry>,
    deferred_scratch: Vec<cqueue::Entry>,
    cqe_scratch: Vec<cqueue::Entry>,
    pending_target_gso_disables: Vec<(u64, u64)>,
    quic_fd: RawFd,
    wake: Arc<ShardWake>,
    udp_gro: bool,
    udp_gso: bool,
    fixed_files: bool,
    recv_armed: bool,
    wake_armed: bool,
    quic_send_sqes: u64,
    quic_send_sqe_segments: u64,
    quic_send_sqe_max_segments: u64,
    #[cfg(test)]
    fail_next_sqe_pushes: usize,
    #[cfg(test)]
    spill_cq_on_next_push_sqe: bool,
}

// SAFETY: `ShardUring` is moved once onto the dedicated shard OS thread and
// used exclusively there. Kernel-visible storage stays at stable addresses
// and is released only after the issuing thread establishes quiescence.
unsafe impl Send for ShardUring {}

impl ShardUring {
    pub(crate) fn try_new(
        quic_fd: RawFd,
        wake: Arc<ShardWake>,
        max_datagram_size: usize,
        udp_gro: bool,
        udp_gso: bool,
    ) -> io::Result<Self> {
        let ring = build_io_uring()?;

        let mut probe = Probe::new();
        ring.submitter().register_probe(&mut probe)?;
        for op in [
            opcode::RecvMsg::CODE,
            opcode::SendMsg::CODE,
            opcode::Send::CODE,
            opcode::PollAdd::CODE,
            opcode::AsyncCancel::CODE,
        ] {
            if !probe.is_supported(op) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("io_uring opcode {op} unavailable"),
                ));
            }
        }

        let control_len = if udp_gro {
            size_of::<ControlBuffer<RECV_CONTROL_WORDS>>()
        } else {
            0
        };
        let header_overhead = 16 + size_of::<libc::sockaddr_storage>() + control_len;
        let (ring_entries, slot_stride) = quic_recv_ring_params(
            max_datagram_size,
            udp_gro,
            header_overhead,
            MAX_DATAGRAM_SIZE,
        );
        let recv_ring = ProvidedBufRing::new(ring_entries, slot_stride)?;

        // SAFETY: `ring_ptr` is page-aligned and stays mapped until after
        // `unregister_buf_ring` in `Drop`.
        unsafe {
            ring.submitter().register_buf_ring_with_flags(
                recv_ring.ring_ptr.as_ptr() as u64,
                ring_entries,
                QUIC_RECV_BGID,
                0,
            )?;
        }

        // SAFETY: `msghdr` template for `RecvMsgMulti` sets only `msg_namelen`
        // and `msg_controllen`; kernel leaves other pointers untouched.
        let mut recv_hdr = Box::new(unsafe { std::mem::zeroed::<libc::msghdr>() });
        recv_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        #[cfg(target_env = "musl")]
        {
            recv_hdr.msg_controllen = control_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            recv_hdr.msg_controllen = control_len;
        }

        let (target_max_datagram_size, target_slot_stride) =
            target_recv_slot_stride(max_datagram_size, MAX_DATAGRAM_SIZE);
        let target_recv_ring =
            match ProvidedBufRing::new(TARGET_RECV_RING_ENTRIES, target_slot_stride) {
                Ok(ring) => ring,
                Err(err) => {
                    let _ = ring.submitter().unregister_buf_ring(QUIC_RECV_BGID);
                    return Err(err);
                }
            };
        // SAFETY: `target_recv_ring.ring_ptr` is page-aligned and stays mapped
        // until after `unregister_buf_ring` in `Drop`.
        let register_target_res = unsafe {
            ring.submitter().register_buf_ring_with_flags(
                target_recv_ring.ring_ptr.as_ptr() as u64,
                TARGET_RECV_RING_ENTRIES,
                TARGET_RECV_BGID,
                0,
            )
        };
        if let Err(err) = register_target_res {
            let _ = ring.submitter().unregister_buf_ring(QUIC_RECV_BGID);
            return Err(err);
        }
        // SAFETY: Zeroed `msghdr` template for connected target UDP `RecvMsgMulti`
        // (`msg_namelen = 0`, `msg_controllen = 0`).
        let target_recv_hdr = Box::new(unsafe { std::mem::zeroed::<libc::msghdr>() });
        let fixed_files = ring
            .submitter()
            .register_files(&[quic_fd, wake.as_raw_fd()])
            .is_ok();

        let mut this = Self {
            ring,
            recv_ring: ManuallyDrop::new(recv_ring),
            recv_hdr: ManuallyDrop::new(recv_hdr),
            target_recv_ring: ManuallyDrop::new(target_recv_ring),
            target_recv_hdr: ManuallyDrop::new(target_recv_hdr),
            target_max_datagram_size,
            target_recvs: TargetRecvTable::with_capacity(16),
            target_recv_rearm: Vec::with_capacity(16),
            target_recv_cancel_queue: Arc::new(TargetRecvCancelQueue::new()),
            target_recv_cancel_scratch: Vec::with_capacity(16),
            quic_send: QuicSendPool::new(udp_gso),
            target_send: TargetSendPool::new(),
            deferred_cqes: Vec::with_capacity(64),
            deferred_scratch: Vec::with_capacity(64),
            cqe_scratch: Vec::with_capacity(64),
            pending_target_gso_disables: Vec::new(),
            quic_fd,
            wake,
            udp_gro,
            udp_gso,
            fixed_files,
            recv_armed: false,
            wake_armed: false,
            quic_send_sqes: 0,
            quic_send_sqe_segments: 0,
            quic_send_sqe_max_segments: 0,
            #[cfg(test)]
            fail_next_sqe_pushes: 0,
            #[cfg(test)]
            spill_cq_on_next_push_sqe: false,
        };

        this.arm_recv();
        this.arm_wake();
        if !this.recv_armed || !this.wake_armed {
            return Err(io::Error::other("io_uring startup SQE enqueue failed"));
        }
        this.ring.submit()?;

        // Check immediately for kernel rejection of `RecvMsgMulti` or multishot `PollAdd`
        // (for example `-EINVAL`/`-EOPNOTSUPP` on older 5.x kernels) so we fall back cleanly.
        let mut startup_err = None;
        let mut cq = this.ring.completion();
        for cqe in &mut cq {
            match cqe.user_data() & TAG_MASK {
                TAG_QUIC_RECV => {
                    this.recv_armed = cqueue::more(cqe.flags());
                    if cqe.result() < 0 && startup_err.is_none() {
                        startup_err = Some(io::Error::from_raw_os_error(-cqe.result()));
                    } else if cqe.result() >= 0 {
                        this.deferred_cqes.push(cqe);
                    }
                }
                TAG_WAKE_POLL => {
                    this.wake_armed = cqueue::more(cqe.flags());
                    if cqe.result() < 0 && startup_err.is_none() {
                        startup_err = Some(io::Error::from_raw_os_error(-cqe.result()));
                    } else if cqe.result() >= 0 {
                        this.deferred_cqes.push(cqe);
                    }
                }
                _ => this.deferred_cqes.push(cqe),
            }
        }
        drop(cq);
        if let Some(err) = startup_err {
            return Err(err);
        }

        Ok(this)
    }

    #[inline]
    pub(crate) fn wake(&self) -> &Arc<ShardWake> {
        &self.wake
    }

    #[inline]
    pub(crate) fn udp_gso_enabled(&self) -> bool {
        self.udp_gso
    }

    #[inline]
    pub(crate) fn quic_send_sqes(&self) -> u64 {
        self.quic_send_sqes
    }

    #[inline]
    pub(crate) fn quic_send_sqe_segments(&self) -> u64 {
        self.quic_send_sqe_segments
    }

    #[inline]
    pub(crate) fn quic_send_sqe_max_segments(&self) -> u64 {
        self.quic_send_sqe_max_segments
    }

    #[inline]
    pub(crate) fn has_completions(&mut self) -> bool {
        !self.deferred_cqes.is_empty()
            || !self.ring.completion().is_empty()
            || self.ring.submission().taskrun()
            || self.ring.submission().cq_overflow()
    }

    #[inline]
    pub(crate) fn pending_sqes(&mut self) -> usize {
        self.ring.submission().len()
    }

    #[inline]
    pub(crate) fn has_in_flight_quic_sends(&self) -> bool {
        self.quic_send.bookkeeping.has_busy_slots()
    }

    pub(crate) fn ensure_armed(&mut self) {
        if !self.recv_armed {
            self.arm_recv();
        }
        if !self.wake_armed {
            self.arm_wake();
        }
        self.flush_target_recv_rearms();
    }

    pub(crate) fn submit(&mut self) -> io::Result<usize> {
        loop {
            match self.ring.submit() {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    pub(crate) fn submit_and_wait(&mut self, timeout: Duration) -> io::Result<()> {
        let ts = Timespec::from(timeout);
        let args = SubmitArgs::new().timespec(&ts);
        loop {
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.raw_os_error() == Some(libc::ETIME) => return Ok(()),
                Err(err) => return Err(err),
            }
        }
    }

    pub(crate) fn start_quic_group(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        if let Some(slot_id) = self.quic_send.bookkeeping.take_active() {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
        self.quic_send.active_group_locked = false;
    }

    /// Finish any active QUIC batch slot and push it onto the SQ without entering the kernel yet.
    pub(crate) fn finish_quic_group(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        if let Some(slot_id) = self.quic_send.bookkeeping.take_active() {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
        self.quic_send.active_group_locked = false;
    }

    /// Serialize directly into a pinned `QuicSendSlot` buffer, coalescing equal-sized
    /// segments into one GSO super-packet when enabled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_write_quic_in_place(
        &mut self,
        write_cap: usize,
        send_quantum: usize,
        shared: bool,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
        write: impl FnOnce(&mut [u8]) -> Result<(usize, quiche::SendInfo), quiche::Error>,
        accept: impl FnOnce(&[u8], quiche::SendInfo) -> bool,
    ) -> Result<(usize, bool), quiche::Error> {
        let gso_limit = if self.udp_gso {
            send_quantum.min(UDP_MAX_GSO_PAYLOAD)
        } else {
            0
        };

        let existing_active = self.quic_send.bookkeeping.active();
        let can_probe_existing = existing_active.is_some_and(|slot_id| {
            let slot = &self.quic_send.slots[slot_id as usize];
            !self.quic_send.active_group_locked
                && self.udp_gso
                && slot.shared == shared
                && slot.segment_size > 0
                && slot.segments < MAX_BATCH_PACKETS
                && slot.len.is_multiple_of(slot.segment_size)
                && slot.len < gso_limit
        });

        let (slot_id, appending) = if can_probe_existing {
            (existing_active.expect("checked above"), true)
        } else {
            let new_slot = match self.acquire_quic_slot(std_socket, metrics) {
                Some(id) => id,
                None => {
                    self.finish_quic_group(std_socket, metrics);
                    match self.acquire_quic_slot(std_socket, metrics) {
                        Some(id) => id,
                        None => {
                            let mut fallback = vec![0u8; write_cap];
                            let (written, info) = write(&mut fallback)?;
                            let accepted = accept(&fallback[..written], info);
                            if accepted {
                                send_quic_direct(std_socket, metrics, &fallback[..written], info);
                            }
                            return Ok((written, accepted));
                        }
                    }
                }
            };
            if let Some(prev) = self.quic_send.bookkeeping.replace_active(Some(new_slot)) {
                self.enqueue_quic_slot(prev, std_socket, metrics);
            }
            self.quic_send.active_group_locked = false;
            (new_slot, false)
        };

        let start = if appending {
            self.quic_send.slots[slot_id as usize].len
        } else {
            0
        };
        let end = start + write_cap;
        self.quic_send.slots[slot_id as usize].ensure_len(end);

        let (written, info) =
            match write(&mut self.quic_send.slots[slot_id as usize].data[start..end]) {
                Ok(result) => result,
                Err(quiche::Error::Done) => {
                    if !appending {
                        let prev = self.quic_send.bookkeeping.take_active();
                        debug_assert_eq!(prev, Some(slot_id));
                        self.quic_send.bookkeeping.release_staged(slot_id);
                    }
                    return Err(quiche::Error::Done);
                }
                Err(err) => {
                    if !appending {
                        let prev = self.quic_send.bookkeeping.take_active();
                        debug_assert_eq!(prev, Some(slot_id));
                        self.quic_send.bookkeeping.release_staged(slot_id);
                    }
                    return Err(err);
                }
            };

        let slot = &mut self.quic_send.slots[slot_id as usize];
        let accepted = accept(&slot.data[start..start + written], info);
        if !accepted {
            if !appending {
                let prev = self.quic_send.bookkeeping.take_active();
                debug_assert_eq!(prev, Some(slot_id));
                self.quic_send.bookkeeping.release_staged(slot_id);
            }
            return Ok((written, false));
        }

        if appending {
            if slot.can_append(written, info, gso_limit, shared) {
                slot.len = start + written;
                slot.segments += 1;
                if written < slot.segment_size || slot.segments >= MAX_BATCH_PACKETS {
                    self.quic_send.active_group_locked = true;
                }
                return Ok((written, true));
            }
            // Packet does not merge into the active super-packet: acquire the next
            // slot while `slot_id` is still active so `acquire_quic_slot` cannot
            // complete and recycle `slot_id` before the disjoint copy.
            let Some(next_slot) = self.acquire_quic_slot(std_socket, metrics) else {
                let taken = self.quic_send.bookkeeping.take_active();
                debug_assert_eq!(taken, Some(slot_id));
                send_quic_direct(
                    std_socket,
                    metrics,
                    &self.quic_send.slots[slot_id as usize].data[start..start + written],
                    info,
                );
                self.enqueue_quic_slot(slot_id, std_socket, metrics);
                self.quic_send.active_group_locked = false;
                return Ok((written, true));
            };
            debug_assert_ne!(next_slot, slot_id);
            let [src, dst] = self
                .quic_send
                .slots
                .get_disjoint_mut([slot_id as usize, next_slot as usize])
                .expect("distinct active send slots");
            dst.reset(&src.data[start..start + written], info, shared);
            let next_active = (self.udp_gso && written > 0).then_some(next_slot);
            let prev = self.quic_send.bookkeeping.replace_active(next_active);
            debug_assert_eq!(prev, Some(slot_id));
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
            self.quic_send.active_group_locked = false;
            if next_active.is_none() {
                self.enqueue_quic_slot(next_slot, std_socket, metrics);
            }
            return Ok((written, true));
        }

        slot.len = written;
        slot.segment_size = written;
        slot.segments = 1;
        slot.shared = shared;
        slot.from = info.from;
        slot.to = info.to;
        if !self.udp_gso || written == 0 {
            let finished = self.quic_send.bookkeeping.take_active().expect("just set");
            self.enqueue_quic_slot(finished, std_socket, metrics);
        }
        Ok((written, true))
    }

    /// Enqueue a packet that could not be serialized directly into a send slot
    /// (for example deferred pacing releases or stateless responses).
    pub(crate) fn push_quic_packet(
        &mut self,
        packet: &[u8],
        info: quiche::SendInfo,
        send_quantum: usize,
        shared: bool,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let gso_limit = if self.udp_gso {
            send_quantum.min(UDP_MAX_GSO_PAYLOAD)
        } else {
            0
        };
        if let Some(slot_id) = self.quic_send.bookkeeping.active() {
            let slot = &mut self.quic_send.slots[slot_id as usize];
            if !self.quic_send.active_group_locked
                && self.udp_gso
                && slot.can_append(packet.len(), info, gso_limit, shared)
            {
                let start = slot.len;
                let end = start + packet.len();
                slot.ensure_len(end);
                slot.data[start..end].copy_from_slice(packet);
                slot.len = end;
                slot.segments += 1;
                if packet.len() < slot.segment_size || slot.segments >= MAX_BATCH_PACKETS {
                    self.quic_send.active_group_locked = true;
                }
                return;
            }
            let taken = self.quic_send.bookkeeping.take_active();
            debug_assert_eq!(taken, Some(slot_id));
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }

        let Some(slot_id) = self.acquire_quic_slot(std_socket, metrics) else {
            send_quic_direct(std_socket, metrics, packet, info);
            return;
        };
        self.quic_send.slots[slot_id as usize].reset(packet, info, shared);
        self.quic_send.active_group_locked = false;
        if self.udp_gso && !packet.is_empty() {
            let prev = self.quic_send.bookkeeping.replace_active(Some(slot_id));
            debug_assert!(prev.is_none());
        } else {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
    }

    /// Submit a staged target-UDP batch into `io_uring`, splitting by `plan_send`
    /// so equal-sized payloads coalesce into a single `UDP_SEGMENT` `SendMsg`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enqueue_target_udp_batch(
        &mut self,
        socket: &Arc<std::net::UdpSocket>,
        conn_index: u64,
        stream_id: u64,
        enable_gso: bool,
        payloads: &mut Vec<Bytes>,
        std_quic_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let fd = socket.as_raw_fd();
        let mut idx = 0;
        while idx < payloads.len() {
            let end = (idx + TARGET_BATCH_SIZE).min(payloads.len());
            let slice = &payloads[idx..end];
            let use_gso = enable_gso && slice[0].len() >= UDP_MIN_GSO_SEGMENT_SIZE;
            let (groups, group_count) = target_udp::plan_send(slice, use_gso);
            for group in groups.iter().take(group_count) {
                let Some(slot_id) = self.acquire_target_slot(std_quic_socket, metrics) else {
                    // Saturated target queue: bound latency by dropping excess UDP.
                    payloads.clear();
                    return;
                };
                let sqe = {
                    let slot = &mut self.target_send.slots[slot_id as usize];
                    slot.socket = Some(Arc::clone(socket));
                    slot.conn_index = conn_index;
                    slot.stream_id = stream_id;
                    slot.segments = group.segments;
                    slot.segment_size = group.segment_size;

                    let mut total = 0usize;
                    for seg_i in 0..group.segments {
                        let bytes = std::mem::take(&mut payloads[idx + group.first + seg_i]);
                        total += bytes.len();
                        slot.payloads[seg_i] = Some(bytes);
                        let stored = slot.payloads[seg_i].as_ref().expect("stored above");
                        slot.iovecs[seg_i] = libc::iovec {
                            iov_base: stored.as_ptr().cast_mut().cast(),
                            iov_len: stored.len(),
                        };
                    }
                    slot.used_len = total;
                    let user_data = encode_slot_user_data(TAG_TARGET_SEND, slot_id);

                    if group.segments == 1 {
                        let bytes = slot.payloads[0].as_ref().expect("stored above");
                        opcode::Send::new(
                            types::Fd(fd),
                            bytes.as_ptr(),
                            u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                        )
                        .flags(libc::MSG_DONTWAIT)
                        .build()
                        .user_data(user_data)
                    } else {
                        let ctrl_len = slot.control.set_udp_segment(group.segment_size as u16);
                        // SAFETY: Zero initializes private/padding fields; `iovecs` and
                        // `control` inside `slot` are pinned until `slot_id` completes.
                        slot.hdr = unsafe { std::mem::zeroed() };
                        slot.hdr.msg_iov = slot.iovecs.as_mut_ptr();
                        #[cfg(target_env = "musl")]
                        {
                            slot.hdr.msg_iovlen = group
                                .segments
                                .try_into()
                                .expect("target UDP send batch fits msg_iovlen");
                            slot.hdr.msg_controllen = ctrl_len as _;
                        }
                        #[cfg(not(target_env = "musl"))]
                        {
                            slot.hdr.msg_iovlen = group.segments;
                            slot.hdr.msg_controllen = ctrl_len;
                        }
                        slot.hdr.msg_control = slot.control.as_mut_ptr().cast();
                        opcode::SendMsg::new(types::Fd(fd), &slot.hdr)
                            .flags(libc::MSG_DONTWAIT as u32)
                            .build()
                            .user_data(user_data)
                    }
                };

                if self.push_sqe(sqe) {
                    self.target_send.bookkeeping.submit_staged(slot_id);
                } else {
                    self.target_send.slots[slot_id as usize].release();
                    self.target_send.bookkeeping.release_staged(slot_id);
                    payloads.clear();
                    return;
                }
            }
            idx = end;
        }
        payloads.clear();
    }

    /// Register a connected native target UDP socket for multishot `RecvMsgMulti`.
    pub(crate) fn register_target_recv(
        &mut self,
        conn_index: u64,
        stream_id: u64,
        header: crate::datagram::DatagramHeader,
        socket: Arc<std::net::UdpSocket>,
    ) -> TargetRecvCancelGuard {
        let token = self.target_recvs.allocate(TargetRecvMeta {
            socket,
            conn_index,
            stream_id,
            header,
        });
        if !self.submit_target_recv_sqe(token, encode_target_recv_user_data(token)) {
            self.target_recvs.rollback_arm(token);
            self.target_recv_rearm.push(token);
        }
        TargetRecvCancelGuard {
            token,
            queue: Arc::clone(&self.target_recv_cancel_queue),
        }
    }

    /// Submit cancellation SQEs for any target UDP tunnels dropped since the last round.
    pub(crate) fn process_target_recv_cancels(&mut self) {
        self.target_recv_cancel_queue
            .drain_into(&mut self.target_recv_cancel_scratch);
        for index in 0..self.target_recv_cancel_scratch.len() {
            let token = self.target_recv_cancel_scratch[index];
            if let TargetCancelAction::SubmitCancel(cancel_ud) =
                self.target_recvs.request_cancel(token)
            {
                let cancel = opcode::AsyncCancel::new(cancel_ud)
                    .build()
                    .user_data(TAG_CANCEL);
                if !self.push_sqe(cancel) {
                    self.target_recvs.rollback_cancel(token);
                    self.target_recv_cancel_queue.push(token);
                }
            }
        }
        self.target_recv_cancel_scratch.clear();
    }

    /// Cancel all active target UDP receives (e.g. when entering shutdown drain)
    /// so multishot sockets cannot keep waking `submit_and_wait`.
    pub(crate) fn cancel_all_target_recvs(&mut self) {
        self.target_recv_rearm.clear();
        let mut to_cancel = Vec::new();
        self.target_recvs.request_cancel_all(&mut to_cancel);
        for (token, cancel_ud) in to_cancel {
            let cancel = opcode::AsyncCancel::new(cancel_ud)
                .build()
                .user_data(TAG_CANCEL);
            if !self.push_sqe(cancel) {
                self.target_recvs.rollback_cancel(token);
                self.target_recv_cancel_queue.push(token);
            }
        }
    }

    /// Drain ready completions, invoking `on_event` for received QUIC datagram
    /// batches (bounded by `quic_recv_budget`), target UDP receives (bounded by
    /// `target_recv_budget`), and target UDP GSO disable requests.
    ///
    /// Returns the number of logical QUIC datagrams delivered to `on_event`.
    pub(crate) fn drain_completions(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
        quic_recv_budget: RecvBudget,
        target_recv_budget: RecvBudget,
        mut on_event: impl FnMut(ShardUringEvent<'_>),
    ) -> usize {
        for (conn_index, stream_id) in self.pending_target_gso_disables.drain(..) {
            on_event(ShardUringEvent::TargetGsoDisable {
                conn_index,
                stream_id,
            });
        }

        let mut cqes = std::mem::take(&mut self.cqe_scratch);
        cqes.clear();
        cqes.append(&mut self.deferred_cqes);
        {
            let mut cq = self.ring.completion();
            cqes.extend(&mut cq);
        }

        let mut batch_deferred = std::mem::take(&mut self.deferred_scratch);
        batch_deferred.clear();
        let mut recv_packets = 0usize;
        let mut recv_bytes = 0usize;
        let mut target_recv_packets = 0usize;

        for cqe in cqes.drain(..) {
            let tag = cqe.user_data() & TAG_MASK;
            match tag {
                TAG_QUIC_RECV => {
                    match quic_recv_budget {
                        RecvBudget::Discard | RecvBudget::Bounded(0) => {
                            self.recv_armed = cqueue::more(cqe.flags());
                            if let Some(bid) = cqueue::buffer_select(cqe.flags()) {
                                self.recv_ring.recycle(bid);
                            }
                            continue;
                        }
                        RecvBudget::Bounded(max_recv) if recv_packets >= max_recv => {
                            batch_deferred.push(cqe);
                            continue;
                        }
                        RecvBudget::Bounded(_) => {}
                    }
                    self.recv_armed = cqueue::more(cqe.flags());
                    let res = cqe.result();
                    if let Some(bid) = cqueue::buffer_select(cqe.flags()) {
                        if res >= 0 {
                            let valid_len = (res as usize).min(self.recv_ring.slot_stride);
                            let parsed = if let Some(slot) = self.recv_ring.slot_mut(bid) {
                                let buf = &slot[..valid_len];
                                parse_recv_msg(buf, &self.recv_hdr, self.udp_gro)
                            } else {
                                None
                            };
                            if let Some((from, payload_start, payload_end, segment_size)) = parsed
                                && let Some(slot) = self.recv_ring.slot_mut(bid)
                            {
                                let payload_len = payload_end - payload_start;
                                let seg_size = match segment_size {
                                    1..=MAX_DATAGRAM_SIZE => segment_size.min(payload_len),
                                    _ => payload_len,
                                }
                                .max(1);
                                recv_packets += payload_len.div_ceil(seg_size);
                                recv_bytes += payload_len;
                                on_event(ShardUringEvent::QuicRecv(UringRecvPacket {
                                    from,
                                    slot,
                                    payload_start,
                                    payload_end,
                                    segment_size,
                                }));
                            }
                        }
                        self.recv_ring.recycle(bid);
                    } else if res < 0 && res != -libc::ENOBUFS && res != -libc::ECANCELED {
                        let err = io::Error::from_raw_os_error(-res);
                        debug!(%err, "io_uring QUIC recv error");
                    }
                }
                TAG_TARGET_RECV => {
                    let Some(token) = decode_target_recv_user_data(cqe.user_data()) else {
                        if let Some(bid) = cqueue::buffer_select(cqe.flags()) {
                            self.target_recv_ring.recycle(bid);
                        }
                        continue;
                    };
                    let Some((conn_index, stream_id, header)) = self
                        .target_recvs
                        .get_meta(token)
                        .map(|meta| (meta.conn_index, meta.stream_id, meta.header))
                    else {
                        if let Some(bid) = cqueue::buffer_select(cqe.flags()) {
                            self.target_recv_ring.recycle(bid);
                        }
                        continue;
                    };
                    let more = cqueue::more(cqe.flags());
                    let bid = cqueue::buffer_select(cqe.flags());
                    let res = cqe.result();
                    let (kind, fatal_err) = if bid.is_some() || res >= 0 || res == -libc::ENOBUFS {
                        (TargetCqeKind::Normal, None)
                    } else if res == -libc::ECANCELED {
                        (TargetCqeKind::Canceled, None)
                    } else {
                        let err = io::Error::from_raw_os_error(-res);
                        if target_udp::is_message_too_large(&err) {
                            (TargetCqeKind::Normal, None)
                        } else {
                            (TargetCqeKind::FatalError, Some(err))
                        }
                    };
                    let policy = target_recv_budget.target_policy(target_recv_packets);
                    match self
                        .target_recvs
                        .on_cqe(cqe.user_data(), more, kind, policy)
                    {
                        TargetCqeAction::IgnoreStale
                        | TargetCqeAction::DropClosing
                        | TargetCqeAction::Released => {
                            if let Some(bid) = bid {
                                self.target_recv_ring.recycle(bid);
                            }
                        }
                        TargetCqeAction::DiscardAndCancel(cancel_ud) => {
                            if let Some(bid) = bid {
                                self.target_recv_ring.recycle(bid);
                            }
                            let cancel = opcode::AsyncCancel::new(cancel_ud)
                                .build()
                                .user_data(TAG_CANCEL);
                            if !self.push_sqe(cancel) {
                                self.target_recvs.rollback_cancel(token);
                                self.target_recv_cancel_queue.push(token);
                            }
                        }
                        TargetCqeAction::Defer => {
                            batch_deferred.push(cqe);
                        }
                        TargetCqeAction::DeliverFatalAndReleased
                        | TargetCqeAction::DeliverFatalKeepWaiting => {
                            if let Some(bid) = bid {
                                self.target_recv_ring.recycle(bid);
                            }
                            if let Some(error) = fatal_err {
                                on_event(ShardUringEvent::TargetRecv {
                                    conn_index,
                                    stream_id,
                                    header,
                                    event: TargetRecvEvent::Error(error),
                                });
                            }
                        }
                        TargetCqeAction::DeliverFatalAndCancel(cancel_ud) => {
                            if let Some(bid) = bid {
                                self.target_recv_ring.recycle(bid);
                            }
                            let cancel = opcode::AsyncCancel::new(cancel_ud)
                                .build()
                                .user_data(TAG_CANCEL);
                            if !self.push_sqe(cancel) {
                                self.target_recvs.rollback_cancel(token);
                                self.target_recv_cancel_queue.push(token);
                            }
                            if let Some(error) = fatal_err {
                                on_event(ShardUringEvent::TargetRecv {
                                    conn_index,
                                    stream_id,
                                    header,
                                    event: TargetRecvEvent::Error(error),
                                });
                            }
                        }
                        action @ (TargetCqeAction::Deliver
                        | TargetCqeAction::DeliverAndRearm(_)) => {
                            if let Some(bid) = bid {
                                if res >= 0 {
                                    let valid_len =
                                        (res as usize).min(self.target_recv_ring.slot_stride);
                                    let parsed = if let Some(slot_buf) =
                                        self.target_recv_ring.slot_mut(bid)
                                    {
                                        let buf = &slot_buf[..valid_len];
                                        types::RecvMsgOut::parse(buf, &self.target_recv_hdr)
                                            .ok()
                                            .map(|msg_out| {
                                                if msg_out.is_payload_truncated()
                                                    || msg_out.payload_data().len()
                                                        > self.target_max_datagram_size
                                                {
                                                    None
                                                } else {
                                                    let payload = msg_out.payload_data();
                                                    let start = payload.as_ptr() as usize
                                                        - buf.as_ptr() as usize;
                                                    Some((start, start + payload.len()))
                                                }
                                            })
                                    } else {
                                        None
                                    };
                                    match parsed {
                                        Some(Some((start, end))) => {
                                            if let Some(slot_buf) =
                                                self.target_recv_ring.slot_mut(bid)
                                            {
                                                target_recv_packets += 1;
                                                on_event(ShardUringEvent::TargetRecv {
                                                    conn_index,
                                                    stream_id,
                                                    header,
                                                    event: TargetRecvEvent::Payload(
                                                        &slot_buf[start..end],
                                                    ),
                                                });
                                            }
                                        }
                                        Some(None) => {
                                            on_event(ShardUringEvent::TargetRecv {
                                                conn_index,
                                                stream_id,
                                                header,
                                                event: TargetRecvEvent::Oversize,
                                            });
                                        }
                                        None => {}
                                    }
                                }
                                self.target_recv_ring.recycle(bid);
                            }
                            if let TargetCqeAction::DeliverAndRearm(rearm_token) = action {
                                self.target_recv_rearm.push(rearm_token);
                            }
                        }
                    }
                }
                TAG_QUIC_SEND => {
                    let (_, slot_id) = decode_slot_user_data(cqe.user_data());
                    self.finish_quic_send_cqe(slot_id, cqe.result(), std_socket, metrics);
                }
                TAG_TARGET_SEND => {
                    let (_, slot_id) = decode_slot_user_data(cqe.user_data());
                    if let Some((conn_index, stream_id)) =
                        self.finish_target_send_cqe(slot_id, cqe.result(), metrics)
                    {
                        on_event(ShardUringEvent::TargetGsoDisable {
                            conn_index,
                            stream_id,
                        });
                    }
                }
                TAG_WAKE_POLL => {
                    self.wake_armed = cqueue::more(cqe.flags());
                    self.wake.drain();
                }
                TAG_QUIC_WRITABLE => {
                    self.quic_send.writable_armed = false;
                    self.flush_pending_quic_retries(std_socket, metrics);
                }
                TAG_CANCEL => {}
                _ => {}
            }
        }

        if !batch_deferred.is_empty() {
            batch_deferred.append(&mut self.deferred_cqes);
            std::mem::swap(&mut self.deferred_cqes, &mut batch_deferred);
        }
        batch_deferred.clear();
        self.deferred_scratch = batch_deferred;

        self.recv_ring.publish();
        self.target_recv_ring.publish();
        if !quic_recv_budget.is_discard() && !self.recv_armed {
            self.arm_recv();
        }
        self.process_target_recv_cancels();
        if target_recv_budget.is_discard() {
            self.target_recv_rearm.clear();
        } else {
            self.flush_target_recv_rearms();
        }

        if recv_packets > 0 {
            metrics.record_receive_batch(recv_packets, recv_bytes);
        }
        self.cqe_scratch = cqes;
        recv_packets
    }

    fn drain_send_only(&mut self, std_socket: &std::net::UdpSocket, metrics: &ShardMetrics) {
        let mut pending = std::mem::take(&mut self.cqe_scratch);
        let mut kept = std::mem::take(&mut self.deferred_scratch);
        for pass in 0..2 {
            pending.clear();
            pending.append(&mut self.deferred_cqes);
            {
                let mut cq = self.ring.completion();
                pending.extend(&mut cq);
            }
            if pending.is_empty() {
                break;
            }
            kept.clear();
            for cqe in pending.drain(..) {
                let (tag, slot_id) = decode_slot_user_data(cqe.user_data());
                match tag {
                    TAG_QUIC_SEND => {
                        self.finish_quic_send_cqe(slot_id, cqe.result(), std_socket, metrics);
                    }
                    TAG_TARGET_SEND => {
                        if let Some(pair) =
                            self.finish_target_send_cqe(slot_id, cqe.result(), metrics)
                        {
                            self.pending_target_gso_disables.push(pair);
                        }
                    }
                    TAG_QUIC_WRITABLE => {
                        self.quic_send.writable_armed = false;
                        self.flush_pending_quic_retries(std_socket, metrics);
                    }
                    _ => kept.push(cqe),
                }
            }
            let spilled_during_drain = !self.deferred_cqes.is_empty();
            if !kept.is_empty() {
                kept.append(&mut self.deferred_cqes);
                std::mem::swap(&mut self.deferred_cqes, &mut kept);
            }
            if !spilled_during_drain || pass == 1 {
                break;
            }
        }
        kept.clear();
        self.deferred_scratch = kept;
        self.cqe_scratch = pending;
    }

    fn finish_quic_send_cqe(
        &mut self,
        slot_id: u16,
        res: i32,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        if res >= 0 {
            if let Some(slot) = self.quic_send.slots.get(slot_id as usize)
                && self.quic_send.bookkeeping.complete_in_flight(slot_id)
            {
                metrics.record_send_batch(slot.segments, slot.len);
            }
            return;
        }

        let err = io::Error::from_raw_os_error(-res);
        if err.kind() == io::ErrorKind::WouldBlock {
            if self.quic_send.bookkeeping.defer_would_block(slot_id) && !self.arm_quic_writable() {
                self.flush_pending_quic_retries_sync(std_socket, metrics);
            }
            return;
        }

        if let Some(slot) = self.quic_send.slots.get(slot_id as usize) {
            if self.udp_gso && (!slot.shared || slot.segments > 1) && quic::is_udp_gso_error(&err) {
                self.udp_gso = false;
                metrics.disable_udp_gso();
                warn!(%err, "UDP GSO unavailable under io_uring, falling back to individual datagrams");
                slot.send_individually(std_socket, metrics);
            } else {
                warn!(%err, "io_uring QUIC socket send error");
            }
        }

        let _ = self.quic_send.bookkeeping.complete_in_flight(slot_id);
    }

    fn finish_target_send_cqe(
        &mut self,
        slot_id: u16,
        res: i32,
        metrics: &ShardMetrics,
    ) -> Option<(u64, u64)> {
        if !self.target_send.bookkeeping.complete_in_flight(slot_id) {
            return None;
        }
        let slot = &mut self.target_send.slots[slot_id as usize];
        let mut disable_gso_for = None;

        if res < 0 {
            let err = io::Error::from_raw_os_error(-res);
            if slot.segments > 1 && target_udp::is_udp_gso_error(&err) {
                let conn_index = slot.conn_index;
                let stream_id = slot.stream_id;
                if let Some(socket) = slot.socket.as_ref() {
                    let mut oversize = 0usize;
                    for seg in slot.payloads[..slot.segments].iter().flatten() {
                        match socket.send(seg) {
                            Ok(_) => {}
                            Err(e) if target_udp::is_message_too_large(&e) => oversize += 1,
                            Err(_) => break,
                        }
                    }
                    metrics.record_udp_target_send_oversize(oversize);
                }
                disable_gso_for = Some((conn_index, stream_id));
            } else if target_udp::is_message_too_large(&err) {
                metrics.record_udp_target_send_oversize(slot.segments.max(1));
            }
        }

        slot.release();
        disable_gso_for
    }

    fn arm_quic_writable(&mut self) -> bool {
        if self.quic_send.writable_armed {
            return true;
        }
        let poll = if self.fixed_files {
            opcode::PollAdd::new(types::Fixed(QUIC_FIXED_FD), libc::POLLOUT as u32)
        } else {
            opcode::PollAdd::new(types::Fd(self.quic_fd), libc::POLLOUT as u32)
        }
        .build()
        .user_data(TAG_QUIC_WRITABLE);
        if self.push_sqe(poll) {
            self.quic_send.writable_armed = true;
            true
        } else {
            false
        }
    }

    fn flush_pending_quic_retries(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let mut retries = std::mem::take(&mut self.quic_send.retry_scratch);
        let count = self
            .quic_send
            .bookkeeping
            .drain_pending_retries_into(&mut retries);
        for &slot_id in &retries[..count] {
            let sqe = {
                let slot = &mut self.quic_send.slots[slot_id as usize];
                if !self.udp_gso && slot.segments > 1 {
                    slot.send_individually(std_socket, metrics);
                    self.quic_send.bookkeeping.release_pending_retry(slot_id);
                    continue;
                }
                slot.prepare_sqe(slot_id, self.quic_fd, self.fixed_files, self.udp_gso)
            };
            if self.push_sqe(sqe) {
                self.quic_send.bookkeeping.resubmit_pending_retry(slot_id);
            } else {
                self.quic_send.slots[slot_id as usize].send_individually(std_socket, metrics);
                self.quic_send.bookkeeping.release_pending_retry(slot_id);
            }
        }
        self.quic_send.retry_scratch = retries;
    }

    fn flush_pending_quic_retries_sync(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let mut retries = std::mem::take(&mut self.quic_send.retry_scratch);
        let count = self
            .quic_send
            .bookkeeping
            .drain_pending_retries_into(&mut retries);
        for &slot_id in &retries[..count] {
            self.quic_send.slots[slot_id as usize].send_individually(std_socket, metrics);
            self.quic_send.bookkeeping.release_pending_retry(slot_id);
        }
        self.quic_send.retry_scratch = retries;
    }

    fn acquire_quic_slot(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) -> Option<u16> {
        if let Some(id) = self.quic_send.bookkeeping.acquire_staged() {
            return Some(id);
        }
        // Reclaim send/writable completions already buffered in `deferred_cqes`
        // or waiting in the kernel CQ without blocking the shard loop.
        self.drain_send_only(std_socket, metrics);
        if let Some(id) = self.quic_send.bookkeeping.acquire_staged() {
            return Some(id);
        }
        if !self.ring.submission().is_empty()
            || self.ring.submission().taskrun()
            || self.ring.submission().cq_overflow()
        {
            if let Err(err) = self.submit()
                && err.raw_os_error() == Some(libc::EBUSY)
            {
                self.drain_send_only(std_socket, metrics);
                let _ = self.submit();
            }
            self.drain_send_only(std_socket, metrics);
            if let Some(id) = self.quic_send.bookkeeping.acquire_staged() {
                return Some(id);
            }
        }
        if self.quic_send.bookkeeping.pending_retry_count() > 0 && !self.arm_quic_writable() {
            self.flush_pending_quic_retries_sync(std_socket, metrics);
            if let Some(id) = self.quic_send.bookkeeping.acquire_staged() {
                return Some(id);
            }
        }
        None
    }

    fn acquire_target_slot(
        &mut self,
        std_quic_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) -> Option<u16> {
        if let Some(id) = self.target_send.bookkeeping.acquire_staged() {
            return Some(id);
        }
        self.drain_send_only(std_quic_socket, metrics);
        if let Some(id) = self.target_send.bookkeeping.acquire_staged() {
            return Some(id);
        }
        if let Err(err) = self.submit()
            && err.raw_os_error() == Some(libc::EBUSY)
        {
            self.drain_send_only(std_quic_socket, metrics);
            let _ = self.submit();
        }
        self.drain_send_only(std_quic_socket, metrics);
        self.target_send.bookkeeping.acquire_staged()
    }

    fn enqueue_quic_slot(
        &mut self,
        slot_id: u16,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let (sqe, segments) = {
            let slot = &mut self.quic_send.slots[slot_id as usize];
            if !self.udp_gso && slot.segments > 1 {
                slot.send_individually(std_socket, metrics);
                self.quic_send.bookkeeping.release_staged(slot_id);
                return;
            }
            let segments = slot.segments;
            let sqe = slot.prepare_sqe(slot_id, self.quic_fd, self.fixed_files, self.udp_gso);
            (sqe, segments)
        };
        if self.push_sqe(sqe) {
            let segments = segments as u64;
            self.quic_send_sqes += 1;
            self.quic_send_sqe_segments += segments;
            self.quic_send_sqe_max_segments = self.quic_send_sqe_max_segments.max(segments);
            self.quic_send.bookkeeping.submit_staged(slot_id);
        } else {
            self.quic_send.slots[slot_id as usize].send_individually(std_socket, metrics);
            self.quic_send.bookkeeping.release_staged(slot_id);
        }
    }

    fn arm_recv(&mut self) {
        let msg = ptr::from_ref::<libc::msghdr>(&self.recv_hdr);
        let sqe = if self.fixed_files {
            opcode::RecvMsgMulti::new(types::Fixed(QUIC_FIXED_FD), msg, QUIC_RECV_BGID)
        } else {
            opcode::RecvMsgMulti::new(types::Fd(self.quic_fd), msg, QUIC_RECV_BGID)
        }
        .build()
        .user_data(TAG_QUIC_RECV);
        if self.push_sqe(sqe) {
            self.recv_armed = true;
        }
    }

    fn submit_target_recv_sqe(&mut self, token: TargetRecvToken, user_data: u64) -> bool {
        let Some(meta) = self.target_recvs.get_meta(token) else {
            return false;
        };
        let fd = meta.socket.as_raw_fd();
        let sqe = opcode::RecvMsgMulti::new(
            types::Fd(fd),
            ptr::from_ref::<libc::msghdr>(&self.target_recv_hdr),
            TARGET_RECV_BGID,
        )
        .build()
        .user_data(user_data);
        self.push_sqe(sqe)
    }

    fn flush_target_recv_rearms(&mut self) {
        if self.target_recv_rearm.is_empty() {
            return;
        }
        let mut pending = std::mem::take(&mut self.target_recv_rearm);
        for token in pending.drain(..) {
            if let Some(user_data) = self.target_recvs.try_rearm(token)
                && !self.submit_target_recv_sqe(token, user_data)
            {
                self.target_recvs.rollback_arm(token);
                self.target_recv_rearm.push(token);
            }
        }
        if self.target_recv_rearm.is_empty() {
            self.target_recv_rearm = pending;
        }
    }

    fn arm_wake(&mut self) {
        let flags = libc::POLLIN as u32;
        let sqe = if self.fixed_files {
            opcode::PollAdd::new(types::Fixed(WAKE_FIXED_FD), flags)
        } else {
            opcode::PollAdd::new(types::Fd(self.wake.as_raw_fd()), flags)
        }
        .multi(true)
        .build()
        .user_data(TAG_WAKE_POLL);
        if self.push_sqe(sqe) {
            self.wake_armed = true;
        }
    }

    fn spill_cq_to_deferred(&mut self) {
        let mut cq = self.ring.completion();
        self.deferred_cqes.extend(&mut cq);
    }

    fn push_sqe(&mut self, sqe: io_uring::squeue::Entry) -> bool {
        #[cfg(test)]
        if self.fail_next_sqe_pushes > 0 {
            self.fail_next_sqe_pushes -= 1;
            return false;
        }
        #[cfg(test)]
        if self.spill_cq_on_next_push_sqe {
            self.spill_cq_on_next_push_sqe = false;
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                let _ = self.submit_and_wait(Duration::from_millis(20));
                self.spill_cq_to_deferred();
                if self.deferred_cqes.iter().any(|cqe| {
                    (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV && !cqueue::more(cqe.flags())
                }) {
                    break;
                }
            }
        }

        if self.ring.submission().is_full()
            && let Err(err) = self.submit()
            && err.raw_os_error() == Some(libc::EBUSY)
        {
            self.spill_cq_to_deferred();
            let _ = self.submit();
        }
        // SAFETY: `sqe` references pinned slots/buffers whose lifetimes are
        // bound to their CQE completion inside `ShardUring`; the SQ is flushed
        // above or retried once on overflow before reporting push failure.
        let pushed = unsafe {
            let mut sq = self.ring.submission();
            if sq.push(&sqe).is_ok() {
                true
            } else {
                drop(sq);
                if let Err(err) = self.submit()
                    && err.raw_os_error() == Some(libc::EBUSY)
                {
                    self.spill_cq_to_deferred();
                    let _ = self.submit();
                }
                let mut sq = self.ring.submission();
                sq.push(&sqe).is_ok()
            }
        };
        if !pushed {
            warn!("io_uring submission queue full; dropping SQE after flush failure");
        }
        pushed
    }

    fn retire_drop_cqe(&mut self, cqe: cqueue::Entry) {
        let (tag, id) = decode_slot_user_data(cqe.user_data());
        match tag {
            TAG_QUIC_RECV => self.recv_armed = cqueue::more(cqe.flags()),
            TAG_WAKE_POLL => self.wake_armed = cqueue::more(cqe.flags()),
            TAG_QUIC_WRITABLE => self.quic_send.writable_armed = false,
            TAG_QUIC_SEND => {
                let _ = self.quic_send.bookkeeping.complete_in_flight(id);
            }
            TAG_TARGET_SEND => {
                if self.target_send.bookkeeping.complete_in_flight(id)
                    && let Some(slot) = self.target_send.slots.get_mut(id as usize)
                {
                    slot.release();
                }
            }
            TAG_TARGET_RECV => {
                self.target_recvs
                    .on_drop_cqe(cqe.user_data(), cqueue::more(cqe.flags()));
            }
            _ => {}
        }
    }

    fn drain_drop_cqes(&mut self) {
        let mut pending = std::mem::take(&mut self.cqe_scratch);
        pending.clear();
        pending.append(&mut self.deferred_cqes);
        {
            let mut cq = self.ring.completion();
            pending.extend(&mut cq);
        }
        for cqe in pending.drain(..) {
            self.retire_drop_cqe(cqe);
        }
        self.cqe_scratch = pending;
    }

    fn outstanding_requests(&self) -> RingRequests {
        RingRequests {
            recv_armed: self.recv_armed,
            wake_armed: self.wake_armed,
            writable_armed: self.quic_send.writable_armed,
            quic_sends: self.quic_send.bookkeeping.in_flight_count(),
            target_sends: self.target_send.bookkeeping.in_flight_count(),
            target_recvs_armed: self.target_recvs.any_armed(),
        }
    }
}

impl Drop for ShardUring {
    fn drop(&mut self) {
        if let Some(active_id) = self.quic_send.bookkeeping.take_active() {
            self.quic_send.bookkeeping.release_staged(active_id);
        }
        self.drain_drop_cqes();
        let mut retries = std::mem::take(&mut self.quic_send.retry_scratch);
        let count = self
            .quic_send
            .bookkeeping
            .drain_pending_retries_into(&mut retries);
        for &slot_id in &retries[..count] {
            self.quic_send.bookkeeping.release_pending_retry(slot_id);
        }
        self.quic_send.retry_scratch = retries;

        if self.recv_armed {
            let cancel = opcode::AsyncCancel::new(TAG_QUIC_RECV)
                .build()
                .user_data(TAG_CANCEL);
            let _ = self.push_sqe(cancel);
        }
        if self.wake_armed {
            let cancel = opcode::AsyncCancel::new(TAG_WAKE_POLL)
                .build()
                .user_data(TAG_CANCEL);
            let _ = self.push_sqe(cancel);
        }
        if self.quic_send.writable_armed {
            let cancel = opcode::AsyncCancel::new(TAG_QUIC_WRITABLE)
                .build()
                .user_data(TAG_CANCEL);
            let _ = self.push_sqe(cancel);
        }
        for slot_id in 0..self.quic_send.slots.len() {
            if self.quic_send.bookkeeping.is_in_flight(slot_id as u16) {
                let cancel =
                    opcode::AsyncCancel::new(encode_slot_user_data(TAG_QUIC_SEND, slot_id as u16))
                        .build()
                        .user_data(TAG_CANCEL);
                let _ = self.push_sqe(cancel);
            }
        }
        for slot_id in 0..self.target_send.slots.len() {
            if self.target_send.bookkeeping.is_in_flight(slot_id as u16) {
                let cancel = opcode::AsyncCancel::new(encode_slot_user_data(
                    TAG_TARGET_SEND,
                    slot_id as u16,
                ))
                .build()
                .user_data(TAG_CANCEL);
                let _ = self.push_sqe(cancel);
            }
        }
        for user_data in self.target_recvs.armed_user_datas().collect::<Vec<_>>() {
            let cancel = opcode::AsyncCancel::new(user_data)
                .build()
                .user_data(TAG_CANCEL);
            let _ = self.push_sqe(cancel);
        }

        // Wait briefly for cancelled in-flight operations to finish referencing
        // slot memory before releasing buffers and unmapping the buffer ring.
        let deadline = Instant::now() + Duration::from_millis(50);
        let ts = Timespec::from(Duration::from_millis(10));
        let args = SubmitArgs::new().timespec(&ts);
        let _ = self.ring.submit();
        let outstanding = loop {
            self.drain_drop_cqes();
            let outstanding = self.outstanding_requests();
            if outstanding.all_retired() || Instant::now() >= deadline {
                break outstanding;
            }
            let _ = self.ring.submitter().submit_with_args(1, &args);
        };

        // Closing an io_uring fd starts asynchronous kernel teardown. On a
        // timeout or unregister failure, retain the kernel-visible allocations
        // because closing the ring would leave no way to observe retirement.
        let submitter = self.ring.submitter();
        // Drop the ring's reference to the listening socket before returning
        // so the next server can bind the same address immediately. Only
        // unregister after retirement because it can wait on fixed-file users.
        if outstanding.can_unregister_fixed_files(self.fixed_files)
            && let Err(error) = submitter.unregister_files()
        {
            warn!(%error, "could not unregister io_uring fixed files");
        }
        let quic_unregistered =
            outstanding.all_retired() && submitter.unregister_buf_ring(QUIC_RECV_BGID).is_ok();
        let target_unregistered =
            outstanding.all_retired() && submitter.unregister_buf_ring(TARGET_RECV_BGID).is_ok();
        if outstanding.can_reclaim_storage(quic_unregistered, target_unregistered) {
            // SAFETY: Terminal CQEs retire all requests referencing the slots
            // and templates, and both provided buffer rings are unregistered.
            // Each allocation is dropped once and never accessed again.
            unsafe {
                ManuallyDrop::drop(&mut self.recv_ring);
                ManuallyDrop::drop(&mut self.recv_hdr);
                ManuallyDrop::drop(&mut self.target_recv_ring);
                ManuallyDrop::drop(&mut self.target_recv_hdr);
                ManuallyDrop::drop(&mut self.quic_send.slots);
                ManuallyDrop::drop(&mut self.target_send.slots);
            }
        } else {
            warn!(
                "io_uring teardown could not confirm retirement; retaining kernel-visible storage"
            );
        }
    }
}

fn send_quic_direct(
    std_socket: &std::net::UdpSocket,
    metrics: &ShardMetrics,
    data: &[u8],
    info: quiche::SendInfo,
) {
    if data.is_empty() {
        return;
    }
    if let Ok(n) = std_socket.send_to(data, info.to)
        && n == data.len()
    {
        metrics.record_send_batch(1, n);
    }
}

fn build_io_uring() -> io::Result<IoUring> {
    if let Ok(ring) = IoUring::builder()
        .setup_single_issuer()
        .setup_coop_taskrun()
        .setup_defer_taskrun()
        .setup_taskrun_flag()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
    {
        return Ok(ring);
    }
    if let Ok(ring) = IoUring::builder()
        .setup_coop_taskrun()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
    {
        return Ok(ring);
    }
    IoUring::builder()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
}

/// Probe whether this Linux kernel allows building a ring with all opcodes
/// required by `ShardUring`.
pub(crate) fn is_supported() -> bool {
    let Ok(ring) = IoUring::new(8) else {
        return false;
    };
    let mut probe = Probe::new();
    if ring.submitter().register_probe(&mut probe).is_err() {
        return false;
    }
    [
        opcode::RecvMsg::CODE,
        opcode::SendMsg::CODE,
        opcode::Send::CODE,
        opcode::PollAdd::CODE,
        opcode::AsyncCancel::CODE,
    ]
    .into_iter()
    .all(|op| probe.is_supported(op))
}

fn parse_recv_msg(
    buffer: &[u8],
    template: &libc::msghdr,
    udp_gro: bool,
) -> Option<(SocketAddr, usize, usize, usize)> {
    let msg_out = types::RecvMsgOut::parse(buffer, template).ok()?;
    if msg_out.is_payload_truncated()
        || msg_out.is_name_data_truncated()
        || (udp_gro && msg_out.is_control_data_truncated())
    {
        return None;
    }

    let name_bytes = msg_out.name_data();
    // SAFETY: Zero is valid initial storage for `sockaddr_storage`; only
    // `name_len` valid bytes are copied from `name_bytes`.
    let mut raw_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let name_len = name_bytes.len().min(size_of::<libc::sockaddr_storage>());
    // SAFETY: `name_bytes` and `raw_addr` are non-overlapping and `name_len` is
    // bounded by both buffers' sizes.
    unsafe {
        ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            (&mut raw_addr as *mut libc::sockaddr_storage).cast::<u8>(),
            name_len,
        );
    }
    let from = quic::raw_to_socket_addr(&raw_addr, name_len as libc::socklen_t)?;

    let payload = msg_out.payload_data();
    if payload.is_empty() {
        return None;
    }
    let payload_start = payload.as_ptr() as usize - buffer.as_ptr() as usize;
    let payload_end = payload_start + payload.len();

    let segment_size = if udp_gro && !msg_out.control_data().is_empty() {
        let control = msg_out.control_data();
        let mut cmsg_buf = ControlBuffer::<RECV_CONTROL_WORDS>::default();
        let copy_len = control
            .len()
            .min(size_of::<ControlBuffer<RECV_CONTROL_WORDS>>());
        // SAFETY: `control` and `cmsg_buf` do not overlap and `copy_len` fits
        // inside `ControlBuffer`.
        unsafe {
            ptr::copy_nonoverlapping(
                control.as_ptr(),
                cmsg_buf.as_mut_ptr().cast::<u8>(),
                copy_len,
            );
        }
        // SAFETY: Zero initializes unused `msghdr` fields; `msg_control` and
        // `msg_controllen` point to the initialized `cmsg_buf` prefix.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = cmsg_buf.as_mut_ptr().cast();
        #[cfg(target_env = "musl")]
        {
            hdr.msg_controllen = copy_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            hdr.msg_controllen = copy_len;
        }
        quic::gro_segment_size(&hdr)
            .filter(|size| *size > 0)
            .unwrap_or(payload.len())
    } else {
        payload.len()
    };

    Some((from, payload_start, payload_end, segment_size))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Instant;

    #[test]
    fn shard_wake_eventfd_notifies_when_sleeping_and_skips_when_awake() {
        let wake = ShardWake::new().expect("eventfd");
        // Awake by default: notify does not populate the eventfd counter.
        wake.notify();
        let mut buf = 0u64;
        // SAFETY: Nonblocking 8-byte read on open eventfd returns EAGAIN when empty.
        let res = unsafe {
            libc::read(
                wake.as_raw_fd(),
                (&mut buf as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
        assert_eq!(res, -1);
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);

        wake.enter_sleep();
        wake.notify();
        // SAFETY: Reading the 8-byte counter written by `notify()`.
        let res = unsafe {
            libc::read(
                wake.as_raw_fd(),
                (&mut buf as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
        assert_eq!(res, size_of::<u64>() as isize);
        assert_eq!(buf, 1);
    }

    #[test]
    fn shard_uring_loopback_recv_multi_send_and_timeout() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        let client_addr = client.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring =
            match ShardUring::try_new(server.as_raw_fd(), wake.clone(), 1350, false, false) {
                Ok(uring) => uring,
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSYS)
                            | Some(libc::EPERM)
                            | Some(libc::EINVAL)
                            | Some(libc::EOPNOTSUPP)
                    ) =>
                {
                    // Restricted container or older kernel without multishot recvmsg/PBUF_RING.
                    return;
                }
                Err(err) => panic!("unexpected ShardUring init failure: {err}"),
            };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");
        client.send_to(b"ping-uring", server_addr).unwrap();

        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.is_empty() && Instant::now() < deadline {
            uring.ensure_armed();
            uring.submit_and_wait(Duration::from_millis(50)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Bounded(64),
                |event| {
                    if let ShardUringEvent::QuicRecv(pkt) = event {
                        let from = pkt.from;
                        pkt.for_each_segment_mut(|seg, peer| {
                            assert_eq!(peer, from);
                            received.push((peer, seg.to_vec()));
                        });
                    }
                },
            );
        }
        assert_eq!(received, vec![(client_addr, b"ping-uring".to_vec())]);

        // Test QUIC send pool round-trip back to client.
        let info = quiche::SendInfo {
            from: server_addr,
            to: client_addr,
            at: Instant::now(),
        };
        uring.start_quic_group(&server, &metrics);
        uring.push_quic_packet(b"pong-uring", info, 1350, true, &server, &metrics);
        uring.finish_quic_group(&server, &metrics);
        uring.submit().unwrap();

        let mut reply_buf = [0u8; 64];
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let _ = client.set_nonblocking(false);
        let (n, peer) = client.recv_from(&mut reply_buf).unwrap();
        assert_eq!(peer, server_addr);
        assert_eq!(&reply_buf[..n], b"pong-uring");

        // Test target UDP send batching and multishot target UDP receive + oversize + cancel.
        let target_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink_addr = target_sink.local_addr().unwrap();
        let target_sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        target_sender.connect(sink_addr).unwrap();
        target_sender.set_nonblocking(true).unwrap();

        let header = crate::datagram::DatagramHeader::new(4).unwrap();
        let cancel_guard = uring.register_target_recv(7, 4, header, Arc::clone(&target_sender));

        let mut staged = vec![Bytes::from_static(b"tgt-a"), Bytes::from_static(b"tgt-b")];
        uring.enqueue_target_udp_batch(&target_sender, 7, 4, false, &mut staged, &server, &metrics);
        uring.submit().unwrap();

        target_sink
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut seen_target = Vec::new();
        for _ in 0..2 {
            let n = target_sink.recv(&mut reply_buf).unwrap();
            seen_target.push(reply_buf[..n].to_vec());
        }
        seen_target.sort();
        assert_eq!(seen_target, vec![b"tgt-a".to_vec(), b"tgt-b".to_vec()]);

        let target_local = target_sender.local_addr().unwrap();
        target_sink.send_to(b"reply-ok", target_local).unwrap();
        let oversize = vec![0x7au8; 1351];
        target_sink.send_to(&oversize, target_local).unwrap();

        let mut got_payload = Vec::new();
        let mut got_oversize = 0usize;
        let target_deadline = Instant::now() + Duration::from_secs(2);
        while (got_payload.is_empty() || got_oversize == 0) && Instant::now() < target_deadline {
            uring.ensure_armed();
            uring.submit_and_wait(Duration::from_millis(50)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Bounded(64),
                |event| {
                    if let ShardUringEvent::TargetRecv {
                        conn_index,
                        stream_id,
                        header: hdr,
                        event,
                    } = event
                    {
                        assert_eq!(conn_index, 7);
                        assert_eq!(stream_id, 4);
                        assert_eq!(hdr, header);
                        match event {
                            TargetRecvEvent::Payload(p) => got_payload.push(p.to_vec()),
                            TargetRecvEvent::Oversize => got_oversize += 1,
                            TargetRecvEvent::Error(e) => {
                                panic!("unexpected target recv error: {e}")
                            }
                        }
                    }
                },
            );
        }
        assert_eq!(got_payload, vec![b"reply-ok".to_vec()]);
        assert_eq!(got_oversize, 1);

        drop(cancel_guard);
        uring.process_target_recv_cancels();
        uring.submit().unwrap();
        uring.drain_completions(
            &server,
            &metrics,
            RecvBudget::Bounded(64),
            RecvBudget::Bounded(64),
            |_| {},
        );
    }

    #[test]
    fn shard_uring_sqe_push_failure_does_not_leak_slots_or_stall() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let client_addr = client.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring = match ShardUring::try_new(server.as_raw_fd(), wake, 1350, false, false) {
            Ok(uring) => uring,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS)
                        | Some(libc::EPERM)
                        | Some(libc::EINVAL)
                        | Some(libc::EOPNOTSUPP)
                ) =>
            {
                return;
            }
            Err(err) => panic!("unexpected ShardUring init failure: {err}"),
        };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");

        // 1. Cancel the initial recv/wake requests and consume their terminal CQEs
        // before injecting re-arm push failures so no duplicate user_data remains in flight.
        for tag in [TAG_QUIC_RECV, TAG_WAKE_POLL] {
            let cancel = opcode::AsyncCancel::new(tag).build().user_data(TAG_CANCEL);
            assert!(uring.push_sqe(cancel));
        }
        uring.submit().unwrap();
        let disarm_deadline = Instant::now() + Duration::from_secs(1);
        while (uring.recv_armed || uring.wake_armed) && Instant::now() < disarm_deadline {
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Discard,
                RecvBudget::Discard,
                |_| {},
            );
        }
        assert!(!uring.recv_armed);
        assert!(!uring.wake_armed);
        uring.fail_next_sqe_pushes = 2;
        uring.ensure_armed();
        assert!(!uring.recv_armed);
        assert!(!uring.wake_armed);
        uring.ensure_armed();
        assert!(uring.recv_armed);
        assert!(uring.wake_armed);
        uring.submit().unwrap();

        // 2. Failing MORE SQEs than the QUIC send pool holds falls back cleanly without
        // leaking in-flight slots or stalling acquire_quic_slot.
        let quic_cap = uring.quic_send.slots.len();
        uring.fail_next_sqe_pushes = quic_cap + 8;
        let info = quiche::SendInfo {
            from: server_addr,
            to: client_addr,
            at: Instant::now(),
        };
        uring.start_quic_group(&server, &metrics);
        for i in 0..(quic_cap + 8) {
            let msg = format!("sqe-fail-{i}");
            uring.push_quic_packet(msg.as_bytes(), info, 1350, true, &server, &metrics);
        }
        uring.finish_quic_group(&server, &metrics);
        assert_eq!(uring.quic_send.bookkeeping.in_flight_count(), 0);
        assert_eq!(uring.quic_send.bookkeeping.pending_retry_count(), 0);
        assert_eq!(uring.quic_send.bookkeeping.kernel_in_flight_count(), 0);
        assert!(!uring.quic_send.bookkeeping.has_busy_slots());
        assert_eq!(uring.quic_send.bookkeeping.free_len(), quic_cap);

        let mut buf = [0u8; 64];
        let (n, peer) = client.recv_from(&mut buf).unwrap();
        assert_eq!(peer, server_addr);
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("sqe-fail-")
        );
        while client.recv_from(&mut buf).is_ok() {}

        // 3. Target UDP batch push failure releases its staged slot immediately.
        let target_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target_sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        target_sender
            .connect(target_sink.local_addr().unwrap())
            .unwrap();
        target_sender.set_nonblocking(true).unwrap();

        let mut staged = vec![Bytes::from_static(b"drop-on-sqe-fail")];
        uring.fail_next_sqe_pushes = 1;
        uring.enqueue_target_udp_batch(&target_sender, 1, 4, false, &mut staged, &server, &metrics);
        assert!(staged.is_empty());
        assert_eq!(uring.target_send.bookkeeping.in_flight_count(), 0);
        assert_eq!(uring.target_send.bookkeeping.pending_retry_count(), 0);
        assert_eq!(uring.target_send.bookkeeping.kernel_in_flight_count(), 0);
        assert!(!uring.target_send.bookkeeping.has_busy_slots());
        assert_eq!(uring.target_send.bookkeeping.free_len(), TARGET_SEND_SLOTS);

        // 4. Target recv registration & cancel roll back and retry cleanly.
        let header = crate::datagram::DatagramHeader::new(4).unwrap();
        uring.fail_next_sqe_pushes = 1;
        let cancel_guard = uring.register_target_recv(1, 4, header, Arc::clone(&target_sender));
        assert!(!uring.target_recvs.any_armed());
        assert_eq!(uring.target_recv_rearm.len(), 1);
        uring.ensure_armed();
        assert!(uring.target_recvs.any_armed());
        assert!(uring.target_recv_rearm.is_empty());

        drop(cancel_guard);
        uring.fail_next_sqe_pushes = 1;
        uring.process_target_recv_cancels();
        assert!(uring.target_recvs.any_armed());
        uring.process_target_recv_cancels();
        uring.submit().unwrap();
        let cancel_deadline = Instant::now() + Duration::from_secs(1);
        while uring.target_recvs.any_armed() && Instant::now() < cancel_deadline {
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Bounded(64),
                |_| {},
            );
        }
        assert!(!uring.target_recvs.any_armed());
    }

    #[test]
    fn shard_uring_discard_budget_drains_deferred_target_cqes_without_spinning() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring = match ShardUring::try_new(server.as_raw_fd(), wake, 1350, false, false) {
            Ok(uring) => uring,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS)
                        | Some(libc::EPERM)
                        | Some(libc::EINVAL)
                        | Some(libc::EOPNOTSUPP)
                ) =>
            {
                return;
            }
            Err(err) => panic!("unexpected ShardUring init failure: {err}"),
        };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");

        let target_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target_sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        target_sender
            .connect(target_sink.local_addr().unwrap())
            .unwrap();
        target_sender.set_nonblocking(true).unwrap();
        let target_local = target_sender.local_addr().unwrap();

        let header = crate::datagram::DatagramHeader::new(4).unwrap();
        let _cancel_guard = uring.register_target_recv(1, 4, header, Arc::clone(&target_sender));
        uring.submit().unwrap();

        // Send a burst of datagrams so at least one TargetRecv CQE overflows the
        // 1-packet budget and lands in `deferred_cqes`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while uring.deferred_cqes.is_empty() && Instant::now() < deadline {
            for i in 0..8 {
                let _ = target_sink.send_to(&[b'x', i], target_local);
            }
            uring.submit_and_wait(Duration::from_millis(50)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Bounded(1),
                |_| {},
            );
        }
        assert!(
            !uring.deferred_cqes.is_empty(),
            "expected deferred target UDP CQEs when budget = 1"
        );

        // Switching to RecvBudget::Discard (shutdown drain) must discard and recycle
        // all deferred and in-flight target CQEs without re-deferring or spinning.
        uring.cancel_all_target_recvs();
        uring.submit().unwrap();
        let mut delivered_target_events = 0usize;
        let drain_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Discard,
                |ev| {
                    if let ShardUringEvent::TargetRecv { .. } = ev {
                        delivered_target_events += 1;
                    }
                },
            );
            assert!(uring.deferred_cqes.is_empty());
            assert!(uring.target_recv_rearm.is_empty());
            if !uring.target_recvs.any_armed() && !uring.has_completions() {
                break;
            }
            assert!(Instant::now() < drain_deadline, "discard drain spun");
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
        }
        assert_eq!(delivered_target_events, 0);
    }

    #[test]
    fn shard_uring_acquire_quic_slot_reclaims_deferred_send_cqe_and_falls_back_without_blocking() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let client_addr = client.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring = match ShardUring::try_new(server.as_raw_fd(), wake, 1350, false, false) {
            Ok(uring) => uring,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS)
                        | Some(libc::EPERM)
                        | Some(libc::EINVAL)
                        | Some(libc::EOPNOTSUPP)
                ) =>
            {
                return;
            }
            Err(err) => panic!("unexpected ShardUring init failure: {err}"),
        };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");

        // Send one QUIC recv + one QUIC send and spill both real CQEs into
        // `deferred_cqes` so `deferred_cqes` holds the completion for `sent_slot`.
        client.send_to(b"keep-in-deferred", server_addr).unwrap();
        let info = quiche::SendInfo {
            from: server_addr,
            to: client_addr,
            at: Instant::now(),
        };
        uring.start_quic_group(&server, &metrics);
        uring.push_quic_packet(b"slot-0-send", info, 1350, true, &server, &metrics);
        uring.finish_quic_group(&server, &metrics);
        uring.submit().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut sent_slot = None;
        while Instant::now() < deadline {
            uring.spill_cq_to_deferred();
            let has_recv = uring
                .deferred_cqes
                .iter()
                .any(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV && cqe.result() >= 0);
            sent_slot = uring
                .deferred_cqes
                .iter()
                .find(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_SEND)
                .map(|cqe| decode_slot_user_data(cqe.user_data()).1);
            if has_recv && sent_slot.is_some() {
                break;
            }
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
        }
        let sent_slot = sent_slot.expect("expected deferred TAG_QUIC_SEND CQE");

        let mut buf = [0u8; 64];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"slot-0-send");

        // Occupy every remaining slot so the send pool is 100% saturated and the
        // kernel CQ is empty, forcing `acquire_quic_slot` to reclaim from `deferred_cqes`.
        let cap = uring.quic_send.slots.len();
        let mut synthetic_slots = Vec::with_capacity(cap.saturating_sub(1));
        while let Some(id) = uring.quic_send.bookkeeping.acquire_staged() {
            uring.quic_send.bookkeeping.submit_staged(id);
            synthetic_slots.push(id);
        }
        assert_eq!(uring.quic_send.bookkeeping.free_len(), 0);
        assert_eq!(uring.quic_send.bookkeeping.in_flight_count(), cap);

        let reclaimed = uring.acquire_quic_slot(&server, &metrics);
        assert_eq!(reclaimed, Some(sent_slot));
        assert!(
            !uring
                .deferred_cqes
                .iter()
                .any(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_SEND)
        );
        assert!(
            uring
                .deferred_cqes
                .iter()
                .any(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV)
        );
        uring.quic_send.bookkeeping.release_staged(sent_slot);

        // Even with `POLLOUT` armed and all slots busy awaiting completions,
        // `push_quic_packet` must not block and must fall back synchronously.
        let retry_slot = uring.quic_send.bookkeeping.acquire_staged().unwrap();
        uring.quic_send.slots[retry_slot as usize].reset(b"wouldblock-retry", info, true);
        uring.quic_send.bookkeeping.submit_staged(retry_slot);
        assert!(uring.quic_send.bookkeeping.defer_would_block(retry_slot));
        uring.quic_send.writable_armed = true;
        assert_eq!(uring.quic_send.bookkeeping.free_len(), 0);

        let start = Instant::now();
        uring.push_quic_packet(
            b"sync-fallback-when-full",
            info,
            1350,
            true,
            &server,
            &metrics,
        );
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "full send pool must fall back synchronously without waiting for POLLOUT"
        );
        let (n, peer) = client.recv_from(&mut buf).unwrap();
        assert_eq!(peer, server_addr);
        assert_eq!(&buf[..n], b"sync-fallback-when-full");

        // Clear synthetic bookkeeping before teardown.
        uring.quic_send.writable_armed = false;
        let mut retries = [0u16; QUIC_SEND_SLOTS_PLAIN];
        let count = uring
            .quic_send
            .bookkeeping
            .drain_pending_retries_into(&mut retries);
        for &id in &retries[..count] {
            uring.quic_send.bookkeeping.release_pending_retry(id);
        }
        for id in synthetic_slots {
            let _ = uring.quic_send.bookkeeping.complete_in_flight(id);
        }
    }

    #[test]
    fn shard_uring_cq_spill_during_drain_preserves_multishot_order() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let client_addr = client.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring = match ShardUring::try_new(server.as_raw_fd(), wake, 1350, false, false) {
            Ok(uring) => uring,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS)
                        | Some(libc::EPERM)
                        | Some(libc::EINVAL)
                        | Some(libc::EOPNOTSUPP)
                ) =>
            {
                return;
            }
            Err(err) => panic!("unexpected ShardUring init failure: {err}"),
        };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");

        // 1. Capture `pkt-1` (multishot `F_MORE`) into `deferred_cqes`.
        client.send_to(b"pkt-1", server_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
            uring.spill_cq_to_deferred();
            if uring
                .deferred_cqes
                .iter()
                .any(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV && cqe.result() >= 0)
            {
                break;
            }
        }

        // 2. Stage a `PendingRetry` QUIC send and capture a real `TAG_QUIC_WRITABLE`
        // CQE after `pkt-1` so draining will execute `push_sqe` mid-batch.
        let retry_slot = uring.quic_send.bookkeeping.acquire_staged().unwrap();
        let info = quiche::SendInfo {
            from: server_addr,
            to: client_addr,
            at: Instant::now(),
        };
        uring.quic_send.slots[retry_slot as usize].reset(b"retry-pkt", info, true);
        uring.quic_send.bookkeeping.submit_staged(retry_slot);
        assert!(uring.quic_send.bookkeeping.defer_would_block(retry_slot));
        assert!(uring.arm_quic_writable());
        uring.submit().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            uring.spill_cq_to_deferred();
            if uring
                .deferred_cqes
                .iter()
                .any(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_WRITABLE)
            {
                break;
            }
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
        }

        // 3. Capture `pkt-2` (multishot `F_MORE`) after `TAG_QUIC_WRITABLE`.
        client.send_to(b"pkt-2", server_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
            uring.spill_cq_to_deferred();
            let recv_count = uring
                .deferred_cqes
                .iter()
                .filter(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV && cqe.result() >= 0)
                .count();
            if recv_count >= 2 {
                break;
            }
        }
        let initial_recvs = uring
            .deferred_cqes
            .iter()
            .filter(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV)
            .count();
        assert_eq!(initial_recvs, 2);
        assert!(
            uring
                .deferred_cqes
                .iter()
                .all(|cqe| (cqe.user_data() & TAG_MASK) != TAG_QUIC_RECV
                    || cqueue::more(cqe.flags()))
        );

        // Queue `AsyncCancel(TAG_QUIC_RECV)` on SQ without submitting yet, then
        // let the mid-drain `TAG_QUIC_WRITABLE` retry submit it and spill the
        // terminal `!F_MORE` CQE while `pkt-2` (`F_MORE`) is still to be deferred.
        let cancel = opcode::AsyncCancel::new(TAG_QUIC_RECV)
            .build()
            .user_data(TAG_CANCEL);
        assert!(uring.push_sqe(cancel));
        uring.spill_cq_on_next_push_sqe = true;

        let mut delivered = Vec::new();
        uring.drain_completions(
            &server,
            &metrics,
            RecvBudget::Bounded(1),
            RecvBudget::Bounded(64),
            |ev| {
                if let ShardUringEvent::QuicRecv(pkt) = ev {
                    pkt.for_each_segment_mut(|seg, _| delivered.push(seg.to_vec()));
                }
            },
        );
        assert_eq!(delivered, vec![b"pkt-1".to_vec()]);
        let deferred_more_flags: Vec<bool> = uring
            .deferred_cqes
            .iter()
            .filter(|cqe| (cqe.user_data() & TAG_MASK) == TAG_QUIC_RECV)
            .map(|cqe| cqueue::more(cqe.flags()))
            .collect();
        assert_eq!(
            deferred_more_flags,
            vec![true, false],
            "older deferred F_MORE CQE must precede newer spilled terminal !F_MORE CQE"
        );

        // Next drain must consume `pkt-2` before terminal `!F_MORE` and re-arm QUIC recv.
        uring.drain_completions(
            &server,
            &metrics,
            RecvBudget::Bounded(64),
            RecvBudget::Bounded(64),
            |ev| {
                if let ShardUringEvent::QuicRecv(pkt) = ev {
                    pkt.for_each_segment_mut(|seg, _| delivered.push(seg.to_vec()));
                }
            },
        );
        assert_eq!(delivered, vec![b"pkt-1".to_vec(), b"pkt-2".to_vec()]);
        assert!(
            uring.recv_armed,
            "QUIC recv must be re-armed after consuming terminal !F_MORE CQE"
        );

        // Confirm the re-armed multishot QUIC receive actually receives `pkt-3`.
        uring.submit().unwrap();
        client.send_to(b"pkt-3", server_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while delivered.len() < 3 && Instant::now() < deadline {
            uring.submit_and_wait(Duration::from_millis(20)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                RecvBudget::Bounded(64),
                RecvBudget::Bounded(64),
                |ev| {
                    if let ShardUringEvent::QuicRecv(pkt) = ev {
                        pkt.for_each_segment_mut(|seg, _| delivered.push(seg.to_vec()));
                    }
                },
            );
        }
        assert_eq!(
            delivered,
            vec![b"pkt-1".to_vec(), b"pkt-2".to_vec(), b"pkt-3".to_vec()]
        );
    }

    #[test]
    fn shard_uring_target_recv_cancel_guard_ignores_stale_generation() {
        let mut table = TargetRecvTable::with_capacity(2);
        let queue = Arc::new(TargetRecvCancelQueue::new());
        let first = table.allocate(10u64);
        assert_eq!(first.slot_id, 0);
        assert_eq!(first.generation, 1);

        let guard1 = TargetRecvCancelGuard {
            token: first,
            queue: Arc::clone(&queue),
        };
        let ud1 = encode_target_recv_user_data(first);

        // Simulate deferred normal CQE finishing last (`more = false`), closing request,
        // and final cancellation releasing slot 0 before a fresh tunnel reuses it.
        assert_eq!(
            table.on_cqe(ud1, true, TargetCqeKind::Normal, TargetRecvPolicy::Deliver),
            TargetCqeAction::Deliver
        );
        assert_eq!(
            table.request_cancel(first),
            TargetCancelAction::SubmitCancel(ud1)
        );
        assert_eq!(
            table.on_cqe(
                ud1,
                false,
                TargetCqeKind::Canceled,
                TargetRecvPolicy::Deliver
            ),
            TargetCqeAction::Released
        );
        assert!(!table.is_active(first));

        let second = table.allocate(20u64);
        assert_eq!(second.slot_id, 0);
        assert_eq!(second.generation, 2);
        assert_eq!(table.get_meta(second), Some(&20));

        // Dropping the stale guard and replaying a stale CQE or rearm must not
        // cancel, disturb, or inspect the new tunnel occupying slot 0.
        drop(guard1);
        let mut drained = Vec::new();
        queue.drain_into(&mut drained);
        assert_eq!(drained, vec![first]);
        assert_eq!(table.request_cancel(first), TargetCancelAction::Ignore);
        assert_eq!(
            table.on_cqe(ud1, false, TargetCqeKind::Normal, TargetRecvPolicy::Deliver),
            TargetCqeAction::IgnoreStale
        );
        assert_eq!(table.try_rearm(first), None);
        assert!(table.is_active(second));
        assert_eq!(table.get_meta(second), Some(&20));
        table.check_invariants();
    }

    #[test]
    fn send_pool_bookkeeping_conserves_slots_across_randomized_traces() {
        let mut pool = SendPoolBookkeeping::new(4);
        let mut retry_scratch = [0u16; 4];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        pool.check_invariants();

        for _ in 0..1024 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let op = (state >> 32) % 6;
            let id_arg = ((state >> 40) % 5) as u16;
            let choice = ((state >> 48) & 1) == 1;

            match op {
                0 => {
                    if let Some(id) = pool.acquire_staged()
                        && let Some(prev) = pool.replace_active(Some(id))
                    {
                        pool.submit_staged(prev);
                    }
                }
                1 => {
                    if let Some(id) = pool.acquire_staged() {
                        if choice {
                            pool.release_staged(id);
                        } else {
                            pool.submit_staged(id);
                        }
                    }
                }
                2 => {
                    if let Some(id) = pool.take_active() {
                        if choice {
                            pool.release_staged(id);
                        } else {
                            pool.submit_staged(id);
                        }
                    }
                }
                3 => {
                    let was_in_flight = pool.is_in_flight(id_arg);
                    assert_eq!(pool.complete_in_flight(id_arg), was_in_flight);
                }
                4 => {
                    let was_in_flight = pool.is_in_flight(id_arg);
                    assert_eq!(pool.defer_would_block(id_arg), was_in_flight);
                }
                _ => {
                    let count = pool.drain_pending_retries_into(&mut retry_scratch);
                    for (idx, &id) in retry_scratch[..count].iter().enumerate() {
                        if ((state >> idx) & 1) == 1 {
                            pool.release_pending_retry(id);
                        } else {
                            pool.resubmit_pending_retry(id);
                        }
                    }
                }
            }
            pool.check_invariants();
            assert!(pool.free_len() + pool.in_flight_count() <= 4);
        }
    }

    #[test]
    fn target_recv_table_conserves_slots_and_blocks_stale_tokens() {
        let mut table = TargetRecvTable::<u64>::with_capacity(4);
        let mut live: Vec<TargetRecvToken> = Vec::new();
        let mut retired: Vec<TargetRecvToken> = Vec::new();
        let mut next_meta = 1u64;
        let mut state: u64 = 0x517c_c1b7_2722_0a95;
        table.check_invariants();

        for _ in 0..1024 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let op = (state >> 32) % 7;
            let more = ((state >> 40) & 1) == 1;
            let policy = match (state >> 46) % 3 {
                0 => TargetRecvPolicy::Deliver,
                1 => TargetRecvPolicy::Defer,
                _ => TargetRecvPolicy::Discard,
            };
            let kind = match (state >> 42) % 3 {
                0 => TargetCqeKind::Normal,
                1 => TargetCqeKind::Canceled,
                _ => TargetCqeKind::FatalError,
            };

            match op {
                0 if live.len() < 4 => {
                    let tok = table.allocate(next_meta);
                    assert_eq!(table.get_meta(tok), Some(&next_meta));
                    next_meta += 1;
                    live.push(tok);
                }
                1 if !live.is_empty() => {
                    let idx = ((state >> 44) as usize) % live.len();
                    let tok = live[idx];
                    match table.request_cancel(tok) {
                        TargetCancelAction::Released => {
                            live.swap_remove(idx);
                            retired.push(tok);
                        }
                        TargetCancelAction::SubmitCancel(_) if ((state >> 49) & 1) == 1 => {
                            table.rollback_cancel(tok);
                        }
                        _ => {}
                    }
                }
                2 if !live.is_empty() => {
                    let idx = ((state >> 44) as usize) % live.len();
                    let tok = live[idx];
                    let ud = encode_target_recv_user_data(tok);
                    let action = table.on_cqe(ud, more, kind, policy);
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
                    match action {
                        TargetCqeAction::Released | TargetCqeAction::DeliverFatalAndReleased => {
                            live.swap_remove(idx);
                            retired.push(tok);
                        }
                        TargetCqeAction::DeliverAndRearm(rearm_tok) if ((state >> 48) & 1) == 1 => {
                            assert_eq!(table.try_rearm(rearm_tok), Some(ud));
                            if ((state >> 50) & 1) == 1 {
                                table.rollback_arm(rearm_tok);
                            }
                        }
                        _ => {}
                    }
                }
                3 if !live.is_empty() => {
                    let idx = ((state >> 44) as usize) % live.len();
                    let tok = live[idx];
                    if table.try_rearm(tok).is_some() && ((state >> 50) & 1) == 1 {
                        table.rollback_arm(tok);
                    }
                }
                4 => {
                    let mut cancels = Vec::new();
                    table.request_cancel_all(&mut cancels);
                    live.retain(|&tok| {
                        if table.is_active(tok) {
                            true
                        } else {
                            retired.push(tok);
                            false
                        }
                    });
                    if ((state >> 51) & 1) == 1 {
                        for (tok, _) in cancels {
                            table.rollback_cancel(tok);
                        }
                    }
                }
                _ if !retired.is_empty() => {
                    let idx = ((state >> 44) as usize) % retired.len();
                    let stale = retired[idx];
                    assert!(!table.is_active(stale));
                    assert_eq!(table.get_meta(stale), None);
                    assert_eq!(table.request_cancel(stale), TargetCancelAction::Ignore);
                    assert_eq!(
                        table.on_cqe(encode_target_recv_user_data(stale), more, kind, policy),
                        TargetCqeAction::IgnoreStale
                    );
                    assert_eq!(table.try_rearm(stale), None);
                    table.rollback_arm(stale);
                    table.rollback_cancel(stale);
                    table.on_drop_cqe(encode_target_recv_user_data(stale), false);
                }
                _ => {}
            }
            for &tok in &live {
                assert!(table.is_active(tok));
            }
            table.check_invariants();
        }
    }

    #[test]
    fn quic_send_sqe_segments_reflect_gso_coalescing_and_two_packet_cap() {
        let try_open_gso_ring =
            || -> Option<(UdpSocket, ShardUring, Arc<ShardMetrics>, SocketAddr)> {
                let server = UdpSocket::bind("127.0.0.1:0").unwrap();
                server.set_nonblocking(true).unwrap();
                let server_addr = server.local_addr().unwrap();
                let wake = Arc::new(ShardWake::new().unwrap());
                let uring = match ShardUring::try_new(server.as_raw_fd(), wake, 1350, false, true) {
                    Ok(uring) => uring,
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOSYS)
                                | Some(libc::EPERM)
                                | Some(libc::EINVAL)
                                | Some(libc::EOPNOTSUPP)
                        ) =>
                    {
                        return None;
                    }
                    Err(err) => panic!("unexpected ShardUring init failure: {err}"),
                };
                let metrics = crate::metrics::Metrics::new(false)
                    .register_listener(server_addr, "http3", "none", 1, true, false)
                    .pop()
                    .expect("single shard metrics");
                Some((server, uring, metrics, server_addr))
            };

        let Some((server_unbounded, mut uring_unbounded, metrics_unbounded, from_unbounded)) =
            try_open_gso_ring()
        else {
            return;
        };
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let payload = [0xABu8; 1200];
        let info = quiche::SendInfo {
            from: from_unbounded,
            to: peer,
            at: Instant::now(),
        };

        uring_unbounded.start_quic_group(&server_unbounded, &metrics_unbounded);
        for _ in 0..16 {
            uring_unbounded.push_quic_packet(
                &payload,
                info,
                MAX_DATAGRAM_SIZE,
                true,
                &server_unbounded,
                &metrics_unbounded,
            );
        }
        uring_unbounded.finish_quic_group(&server_unbounded, &metrics_unbounded);
        assert_eq!(uring_unbounded.quic_send_sqes(), 1);
        assert_eq!(uring_unbounded.quic_send_sqe_segments(), 16);
        assert_eq!(uring_unbounded.quic_send_sqe_max_segments(), 16);

        let Some((server_capped, mut uring_capped, metrics_capped, from_capped)) =
            try_open_gso_ring()
        else {
            return;
        };
        let info_capped = quiche::SendInfo {
            from: from_capped,
            to: peer,
            at: Instant::now(),
        };
        uring_capped.start_quic_group(&server_capped, &metrics_capped);
        for _ in 0..16 {
            uring_capped.push_quic_packet(
                &payload,
                info_capped,
                2 * payload.len(),
                true,
                &server_capped,
                &metrics_capped,
            );
        }
        uring_capped.finish_quic_group(&server_capped, &metrics_capped);
        assert_eq!(uring_capped.quic_send_sqes(), 8);
        assert_eq!(uring_capped.quic_send_sqe_segments(), 16);
        assert_eq!(uring_capped.quic_send_sqe_max_segments(), 2);
    }

    #[test]
    fn recv_control_buffer_fits_gro_and_rxq_ovfl_cmsgs() {
        // SAFETY: CMSG_SPACE only computes layout for constant payload sizes.
        let required = unsafe {
            libc::CMSG_SPACE(size_of::<u16>() as _) + libc::CMSG_SPACE(size_of::<u32>() as _)
        } as usize;
        assert!(size_of::<ControlBuffer<RECV_CONTROL_WORDS>>() >= required);
    }
}
