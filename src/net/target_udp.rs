//! Batched datagram I/O for the per-tunnel target sockets.
//!
//! Relaying one datagram used to cost one `recvfrom` and one `sendto`, which
//! made the target sockets — not the QUIC listener — the largest syscall
//! consumer under load. These helpers move both directions to `recvmmsg`/
//! `sendmmsg` so a burst costs one syscall instead of one per datagram.
//!
//! The sockets are connected, so no address is carried per message.

use std::io;
use std::net::UdpSocket;

/// RFC 9298 requires the proxy to avoid introducing IP fragmentation when
/// sending to a UDP target. On Linux, require path MTU discovery for both
/// address families. macOS uses the per-family don't-fragment options.
pub(crate) fn prevent_fragmentation(socket: &UdpSocket, ipv4: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;

        #[cfg(target_os = "linux")]
        let (level, option, value) = if ipv4 {
            (
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )
        };
        #[cfg(target_os = "macos")]
        let (level, option, value): (_, _, libc::c_int) = if ipv4 {
            (libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)
        };

        // SAFETY: The borrowed socket keeps the descriptor alive, and the
        // option accepts a pointer to a live c_int for this call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (socket, ipv4);
    Ok(())
}

pub(crate) fn is_message_too_large(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EMSGSIZE)
}

mod plan;
pub use plan::TARGET_BATCH_SIZE;

#[cfg(target_os = "linux")]
use super::quic::ControlBuffer;

#[cfg(target_os = "linux")]
pub(crate) use plan::UDP_MIN_GSO_SEGMENT_SIZE;

#[cfg(target_os = "linux")]
pub(crate) fn plan_send<T: AsRef<[u8]>>(
    payloads: &[T],
    enable_gso: bool,
) -> ([plan::SendGroup; TARGET_BATCH_SIZE], usize) {
    plan::plan_send(payloads.len(), |i| payloads[i].as_ref().len(), enable_gso)
}

/// Probe whether Linux accepts UDP segmentation offload on this socket.
///
/// The option is reset immediately: actual super-packets carry a per-message
/// `UDP_SEGMENT` control message.
#[cfg(target_os = "linux")]
pub fn detect_udp_gso(fd: std::os::fd::RawFd, segment_size: usize) -> bool {
    let segment_size = segment_size.min(u16::MAX as usize) as libc::c_int;
    let disabled: libc::c_int = 0;

    // SAFETY: Both values are valid integer socket-option payloads and `fd`
    // belongs to a live UDP socket.
    unsafe {
        if libc::setsockopt(
            fd,
            libc::IPPROTO_UDP,
            libc::UDP_SEGMENT,
            (&segment_size as *const libc::c_int).cast(),
            std::mem::size_of_val(&segment_size) as libc::socklen_t,
        ) != 0
        {
            return false;
        }

        libc::setsockopt(
            fd,
            libc::IPPROTO_UDP,
            libc::UDP_SEGMENT,
            (&disabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&disabled) as libc::socklen_t,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
pub fn is_udp_gso_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EIO) | Some(libc::ENOPROTOOPT) | Some(libc::EOPNOTSUPP)
    )
}

/// Reusable storage for one batched read from a target socket.
pub struct TargetRecvBatch {
    storage: Vec<u8>,
    lengths: [usize; TARGET_BATCH_SIZE],
    slot_count: usize,
    max_datagram_size: usize,
    #[cfg(target_os = "linux")]
    truncated: [bool; TARGET_BATCH_SIZE],
}

impl TargetRecvBatch {
    /// Aligned byte stride reserved for each datagram slot.
    #[inline]
    pub fn slot_stride_for(max_datagram_size: usize) -> usize {
        ((max_datagram_size.max(1) + 1) + 63) & !63
    }

    /// Allocate one batch using the server's maximum QUIC datagram size.
    ///
    /// Matching the configured transport limit means every response that can
    /// fit on the client path can be received intact. One extra sentinel byte
    /// makes oversized datagrams detectable even where the portable `recv` API
    /// does not expose `MSG_TRUNC`.
    pub fn new(max_datagram_size: usize) -> Self {
        Self::with_slots(max_datagram_size, TARGET_BATCH_SIZE)
    }

    /// Allocate a receive batch bounded to `slots` (`1..=TARGET_BATCH_SIZE`).
    pub fn with_slots(max_datagram_size: usize, slots: usize) -> Self {
        let max_datagram_size = max_datagram_size.max(1);
        let slot_count = slots.clamp(1, TARGET_BATCH_SIZE);
        let slot_stride = Self::slot_stride_for(max_datagram_size);
        Self {
            storage: vec![0; slot_stride * slot_count],
            lengths: [0; TARGET_BATCH_SIZE],
            slot_count,
            max_datagram_size,
            #[cfg(target_os = "linux")]
            truncated: [false; TARGET_BATCH_SIZE],
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    #[cfg(test)]
    #[inline]
    pub fn storage_len(&self) -> usize {
        self.storage.len()
    }

    /// The datagrams from the last read, oversized ones already dropped.
    pub fn datagrams(&self, count: usize) -> impl Iterator<Item = &[u8]> {
        let count = count.min(self.slot_count);
        let slot_stride = self.slot_stride();
        (0..count)
            .filter(move |index| self.is_deliverable(*index))
            .map(move |index| {
                let start = index * slot_stride;
                &self.storage[start..start + self.lengths[index]]
            })
    }

    #[inline]
    fn recv_capacity(&self) -> usize {
        self.max_datagram_size + 1
    }

    #[inline]
    fn slot_stride(&self) -> usize {
        Self::slot_stride_for(self.max_datagram_size)
    }

    /// Whether this slot can be forwarded to the client.
    ///
    /// A response above the configured QUIC transport limit cannot reach the
    /// client intact. Drop both responses detected by the sentinel byte and
    /// responses the Linux kernel explicitly marked as truncated.
    fn is_deliverable(&self, index: usize) -> bool {
        #[cfg(target_os = "linux")]
        let truncated = self.truncated[index];
        #[cfg(not(target_os = "linux"))]
        let truncated = false;
        plan::deliverable(self.lengths[index], self.max_datagram_size, truncated)
    }

    /// First buffer, for the portable single-datagram path.
    #[cfg(any(not(target_os = "linux"), test))]
    pub fn first_mut(&mut self) -> &mut [u8] {
        let end = self.recv_capacity();
        &mut self.storage[..end]
    }

    #[cfg(any(not(target_os = "linux"), test))]
    pub fn set_single(&mut self, len: usize) {
        self.lengths[0] = len;
        #[cfg(target_os = "linux")]
        {
            self.truncated[0] = false;
        }
    }
}

/// Read up to a batch of datagrams from a connected socket in one syscall.
///
/// The caller should pass a connected, nonblocking UDP socket. An invalid or
/// incompatible descriptor is reported by the kernel; all userspace pointers
/// passed to it are constructed and retained inside this function.
#[cfg(target_os = "linux")]
pub fn recv_mmsg(fd: std::os::fd::RawFd, batch: &mut TargetRecvBatch) -> std::io::Result<usize> {
    use std::mem::MaybeUninit;
    use std::os::raw::c_void;

    // Rebuilt per call because these hold raw pointers into `batch`.
    let mut iovecs: [MaybeUninit<libc::iovec>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];
    let mut headers: [MaybeUninit<libc::mmsghdr>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];

    let recv_capacity = batch.recv_capacity();
    let slot_stride = batch.slot_stride();
    let slot_count = batch.slot_count;
    for (index, slot) in batch.storage.chunks_exact_mut(slot_stride).enumerate() {
        let iovec = iovecs[index].write(libc::iovec {
            iov_base: slot.as_mut_ptr().cast::<c_void>(),
            iov_len: recv_capacity,
        });
        // SAFETY: Zero is a valid initial representation for `mmsghdr`; every
        // field read by `recvmmsg` is assigned explicitly below.
        let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
        header.msg_hdr.msg_iov = iovec;
        header.msg_hdr.msg_iovlen = 1;
        header.msg_hdr.msg_flags = 0;
        headers[index].write(header);
    }

    // SAFETY: Every header in `headers[..slot_count]` points at initialized
    // iovec and slot storage above for the duration of this nonblocking call.
    // `recvmmsg` is a real syscall in musl, but this goes direct for the same
    // reason the send side does.
    let result = unsafe {
        libc::syscall(
            libc::SYS_recvmmsg,
            fd as libc::c_long,
            headers.as_mut_ptr().cast::<libc::mmsghdr>() as usize as libc::c_long,
            slot_count as libc::c_long,
            libc::MSG_DONTWAIT as libc::c_long,
            0_i64,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let received = (result as usize).min(slot_count);
    for (index, header) in headers.iter().take(received).enumerate() {
        // SAFETY: `received` is bounded by the initialized `slot_count` prefix,
        // and the kernel populated length and flags for each received message.
        let header = unsafe { header.assume_init_ref() };
        batch.lengths[index] = (header.msg_len as usize).min(recv_capacity);
        batch.truncated[index] = header.msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
    }
    Ok(received)
}

/// # Safety
/// `headers` must point to at least `count` initialized `mmsghdr` values whose
/// interior iovec and payload buffers remain valid for the synchronous syscall.
#[cfg(target_os = "linux")]
unsafe fn raw_send_mmsg(
    fd: std::os::fd::RawFd,
    headers: *mut libc::mmsghdr,
    count: usize,
) -> std::io::Result<usize> {
    let count = count.min(TARGET_BATCH_SIZE);
    // SAFETY: The caller keeps every buffer referenced by the first `count`
    // headers alive for this nonblocking call. Issued as a raw syscall because
    // musl's `sendmmsg` wrapper degrades into a loop of `sendmsg`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_sendmmsg,
            fd as libc::c_long,
            headers as usize as libc::c_long,
            count as libc::c_long,
            libc::MSG_DONTWAIT as libc::c_long,
        )
    };
    if result < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok((result as usize).min(count))
    }
}

#[cfg(target_os = "linux")]
fn send_mmsg_plain<T: AsRef<[u8]>>(
    fd: std::os::fd::RawFd,
    payloads: &[T],
) -> std::io::Result<usize> {
    use std::mem::MaybeUninit;
    use std::os::raw::c_void;

    let count = payloads.len().min(TARGET_BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }
    if count == 1 {
        let bytes = payloads[0].as_ref();
        // SAFETY: `fd` is a live connected nonblocking UDP socket and `bytes`
        // stays readable across this synchronous `send` syscall.
        let result = unsafe {
            libc::send(
                fd,
                bytes.as_ptr().cast::<c_void>(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        };
        return if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(1)
        };
    }

    // Keep the disabled and small-datagram path equivalent to the original
    // sendmmsg adapter: one setup pass and no GSO planning or control buffers.
    let mut iovecs: [MaybeUninit<libc::iovec>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];
    let mut headers: [MaybeUninit<libc::mmsghdr>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];

    for (index, payload) in payloads.iter().take(count).enumerate() {
        let bytes = payload.as_ref();
        let iovec = iovecs[index].write(libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: bytes.len(),
        });
        // SAFETY: Zero is a valid initial representation for `mmsghdr`; every
        // field read by `sendmmsg` is assigned explicitly below.
        let mut header: libc::mmsghdr = unsafe { std::mem::zeroed() };
        header.msg_hdr.msg_iov = iovec;
        header.msg_hdr.msg_iovlen = 1;
        headers[index].write(header);
    }

    // SAFETY: Every header in `headers[..count]` points at the live iovec and
    // payload storage above for the duration of `raw_send_mmsg`.
    unsafe { raw_send_mmsg(fd, headers.as_mut_ptr().cast::<libc::mmsghdr>(), count) }
}

/// Send a batch of datagrams on a connected socket in one syscall.
///
/// Returns how many logical datagrams were accepted; the caller drops the
/// rest. With GSO enabled, several logical datagrams can be accepted as one
/// kernel message.
///
/// The caller should pass a connected, nonblocking UDP socket. An invalid or
/// incompatible descriptor is reported by the kernel; all userspace pointers
/// passed to it are constructed and retained inside this function.
#[cfg(target_os = "linux")]
pub fn send_mmsg<T: AsRef<[u8]>>(
    fd: std::os::fd::RawFd,
    payloads: &[T],
    enable_gso: bool,
) -> std::io::Result<usize> {
    use std::mem::MaybeUninit;
    use std::os::raw::c_void;

    let count = payloads.len().min(TARGET_BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }
    let payloads = &payloads[..count];

    // Batches normally carry one traffic shape. If the first segment is small,
    // retain the exact low-overhead sendmmsg path for the whole batch; a later
    // large datagram can start a GSO batch on the next event-loop round.
    if !enable_gso || payloads[0].as_ref().len() < plan::UDP_MIN_GSO_SEGMENT_SIZE {
        return send_mmsg_plain(fd, payloads);
    }

    let (groups, group_count) = plan_send(payloads, true);

    let mut iovecs: [MaybeUninit<libc::iovec>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];
    for (index, payload) in payloads.iter().take(count).enumerate() {
        let bytes = payload.as_ref();
        iovecs[index].write(libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: bytes.len(),
        });
    }

    if group_count == 1 {
        let group = &groups[0];
        let mut control = MaybeUninit::<ControlBuffer>::uninit();
        // SAFETY: Zero is a valid initial representation for `msghdr`; every
        // field read by `sendmsg` is initialized below.
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_iov = iovecs[group.first].as_mut_ptr();
        #[cfg(target_env = "musl")]
        {
            header.msg_iovlen = group
                .segments
                .try_into()
                .expect("target UDP send batch fits msg_iovlen");
        }
        #[cfg(not(target_env = "musl"))]
        {
            header.msg_iovlen = group.segments;
        }
        if group.segments > 1 {
            let (buf, control_len) = ControlBuffer::udp_segment(group.segment_size as u16);
            header.msg_control = control.write(buf).as_mut_ptr().cast::<c_void>();
            header.msg_controllen = control_len as _;
        }
        // SAFETY: `header` references initialized iovecs (`group.first..group.first + group.segments`),
        // live payload slices, and `ControlBuffer` for the duration of this nonblocking `sendmsg`.
        let sent = unsafe { libc::sendmsg(fd, &header, libc::MSG_DONTWAIT) };
        let result = if sent < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(1)
        };
        return plan::sent_datagrams(&groups[..1], result, is_message_too_large, || {
            send_mmsg_plain(fd, payloads)
        });
    }

    let mut headers: [MaybeUninit<libc::mmsghdr>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];
    let mut controls: [MaybeUninit<ControlBuffer>; TARGET_BATCH_SIZE] =
        [const { MaybeUninit::uninit() }; TARGET_BATCH_SIZE];

    for (index, group) in groups.iter().take(group_count).enumerate() {
        // SAFETY: Zero is a valid initial representation for `mmsghdr`; every
        // field read by `sendmmsg` is assigned explicitly below.
        let mut mmsghdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        let header = &mut mmsghdr.msg_hdr;
        // Connected socket, so the destination is implicit.
        header.msg_iov = iovecs[group.first].as_mut_ptr();
        // glibc exposes msg_iovlen as size_t while musl uses the kernel ABI's
        // int. Keep the assignments separate so each target sees its native
        // type and glibc Clippy does not flag an identity conversion.
        #[cfg(target_env = "musl")]
        {
            header.msg_iovlen = group
                .segments
                .try_into()
                .expect("target UDP send batch fits msg_iovlen");
        }
        #[cfg(not(target_env = "musl"))]
        {
            header.msg_iovlen = group.segments;
        }
        if group.segments > 1 {
            let (buf, control_len) = ControlBuffer::udp_segment(group.segment_size as u16);
            header.msg_control = controls[index].write(buf).as_mut_ptr().cast::<c_void>();
            header.msg_controllen = control_len as _;
        }
        header.msg_flags = 0;
        headers[index].write(mmsghdr);
    }

    // SAFETY: Every header in `headers[..group_count]` points at initialized
    // iovecs (`0..count`), live payload slices, and initialized control storage
    // above.
    let result = unsafe {
        raw_send_mmsg(
            fd,
            headers.as_mut_ptr().cast::<libc::mmsghdr>(),
            group_count,
        )
    };
    plan::sent_datagrams(&groups[..group_count], result, is_message_too_large, || {
        send_mmsg_plain(fd, payloads)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_batch_reports_only_received_datagrams() {
        let mut batch = TargetRecvBatch::new(3);
        batch.first_mut()[..3].copy_from_slice(b"abc");
        batch.set_single(3);

        let collected: Vec<&[u8]> = batch.datagrams(1).collect();
        assert_eq!(collected, [b"abc".as_slice()]);
    }

    #[test]
    fn recv_batch_count_is_clamped_to_capacity() {
        let batch = TargetRecvBatch::new(64);
        assert_eq!(batch.datagrams(usize::MAX).count(), TARGET_BATCH_SIZE);
    }

    #[test]
    fn recv_batch_uses_the_configured_datagram_size() {
        let mut batch = TargetRecvBatch::new(9_000);
        assert_eq!(batch.first_mut().len(), 9_001);

        let mut minimum = TargetRecvBatch::new(0);
        assert_eq!(minimum.first_mut().len(), 2);
    }

    #[test]
    fn oversized_datagram_is_dropped_without_a_truncation_flag() {
        let mut batch = TargetRecvBatch::new(3);
        batch.first_mut().copy_from_slice(b"abcd");
        batch.set_single(4);

        assert_eq!(batch.datagrams(1).count(), 0);
    }

    #[test]
    fn bounded_slot_batch_caps_allocation_and_preserves_max_datagram() {
        let mut batch = TargetRecvBatch::with_slots(65_527, 1);
        assert_eq!(batch.slot_count(), 1);
        assert_eq!(batch.storage_len(), 64 * 1024);
        assert_eq!(batch.datagrams(usize::MAX).count(), 1);

        batch.first_mut()[..65_527].fill(0x5a);
        batch.set_single(65_527);
        let collected: Vec<&[u8]> = batch.datagrams(1).collect();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].len(), 65_527);

        batch.first_mut()[..65_528].fill(0x5a);
        batch.set_single(65_528);
        assert_eq!(batch.datagrams(1).count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gso_plan_groups_equal_segments_and_a_short_tail() {
        let payloads = vec![vec![1; 1_200], vec![2; 1_200], vec![3; 600], vec![4; 1_200]];
        let (groups, count) = plan_send(&payloads, true);

        assert_eq!(
            &groups[..count],
            &[
                plan::SendGroup {
                    first: 0,
                    segments: 3,
                    segment_size: 1_200,
                },
                plan::SendGroup {
                    first: 3,
                    segments: 1,
                    segment_size: 1_200,
                },
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_gso_plan_keeps_every_datagram_separate() {
        let payloads = vec![vec![1; 1_200], vec![2; 1_200], vec![3; 600]];
        let (groups, count) = plan_send(&payloads, false);

        assert_eq!(count, 3);
        assert!(groups[..count].iter().all(|group| group.segments == 1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gso_plan_keeps_small_datagrams_on_the_sendmmsg_path() {
        let payloads = vec![vec![1; 64], vec![2; 64], vec![3; 32]];
        let (groups, count) = plan_send(&payloads, true);

        assert_eq!(count, 3);
        assert!(groups[..count].iter().all(|group| group.segments == 1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gso_plan_keeps_an_empty_datagram_separate() {
        let payloads = vec![vec![1; 1_200], vec![], vec![2; 1_200]];
        let (groups, count) = plan_send(&payloads, true);

        assert_eq!(count, 3);
        assert!(groups[..count].iter().all(|group| group.segments == 1));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn control_buffer_fits_udp_segment_message() {
        // SAFETY: The argument is a small constant payload length.
        let required = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as _) as usize };
        assert!(std::mem::size_of::<ControlBuffer>() >= required);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gso_scatter_gather_preserves_datagram_boundaries() {
        use std::os::fd::AsRawFd as _;

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        sender.set_nonblocking(true).unwrap();
        if !detect_udp_gso(sender.as_raw_fd(), 1_200) {
            return;
        }

        let payloads = vec![vec![1; 1_200], vec![2; 1_200], vec![3; 600]];
        let sent = send_mmsg(sender.as_raw_fd(), &payloads, true).unwrap();
        assert_eq!(sent, payloads.len());

        let expected = [(1_200, 1), (1_200, 2), (600, 3)];
        let mut buffer = [0; 1_500];
        for (len, byte) in expected {
            let received = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                receiver.recv(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(received, len);
            assert!(buffer[..received].iter().all(|value| *value == byte));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gso_enabled_small_datagrams_use_plain_sendmmsg() {
        use std::os::fd::AsRawFd as _;

        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        sender.set_nonblocking(true).unwrap();

        let payloads = vec![vec![1; 64], vec![2; 64], vec![3; 32]];
        let sent = send_mmsg(sender.as_raw_fd(), &payloads, true).unwrap();
        assert_eq!(sent, payloads.len());

        let expected = [(64, 1), (64, 2), (32, 3)];
        let mut buffer = [0; 128];
        for (len, byte) in expected {
            let received = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                receiver.recv(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(received, len);
            assert!(buffer[..received].iter().all(|value| *value == byte));
        }
    }

    /// A response too large for a QUIC DATAGRAM cannot reach the client, and
    /// forwarding the truncated prefix would corrupt it.
    #[cfg(target_os = "linux")]
    #[test]
    fn truncated_datagrams_are_dropped() {
        let mut batch = TargetRecvBatch::new(2_048);
        batch.set_single(2_048);
        batch.truncated[0] = true;
        assert_eq!(batch.datagrams(1).count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn safe_batch_wrappers_reject_invalid_descriptors() {
        let mut batch = TargetRecvBatch::new(1_350);
        let receive_error = recv_mmsg(-1, &mut batch).unwrap_err();
        assert_eq!(receive_error.raw_os_error(), Some(libc::EBADF));

        let send_error = send_mmsg(-1, &[vec![0; 64]], false).unwrap_err();
        assert_eq!(send_error.raw_os_error(), Some(libc::EBADF));
    }
}
