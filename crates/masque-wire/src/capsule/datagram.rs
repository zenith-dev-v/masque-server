//! Incremental DATAGRAM capsule reader. Other capsule values are skipped.

use std::borrow::Cow;

use super::decoder::DecodeError;
use super::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_COMPRESSION_ACK,
    CAPSULE_COMPRESSION_ASSIGN, CAPSULE_COMPRESSION_CLOSE, CAPSULE_DATAGRAM,
    CAPSULE_ROUTE_ADVERTISEMENT,
};
use crate::varint;

#[derive(Clone, Copy)]
enum ControlKind {
    None,
    Ip(usize),
    UdpBind(usize),
}

trait ValueBuffer: Sized {
    fn with_cap(cap: usize) -> Self;
    fn extend_bytes(&mut self, data: &[u8]);
}

impl ValueBuffer for Vec<u8> {
    fn with_cap(cap: usize) -> Self {
        Vec::with_capacity(cap)
    }

    fn extend_bytes(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.extend_from_slice(data);
        }
    }
}

enum DecodedValue<'a, B> {
    Borrowed(&'a [u8]),
    Owned(B),
}

struct DatagramCapsulesCore<B> {
    header: [u8; 16],
    header_len: usize,
    remaining: u64,
    value: Option<B>,
    limit: usize,
    controls: ControlKind,
    kind: u64,
}

impl<B: ValueBuffer> DatagramCapsulesCore<B> {
    fn new(limit: usize) -> Self {
        Self {
            header: [0; 16],
            header_len: 0,
            remaining: 0,
            value: None,
            limit,
            controls: ControlKind::None,
            kind: CAPSULE_DATAGRAM,
        }
    }

    fn with_ip_controls(limit: usize, control_limit: usize) -> Self {
        Self {
            controls: ControlKind::Ip(control_limit),
            ..Self::new(limit)
        }
    }

    fn with_udp_bind_controls(limit: usize, control_limit: usize) -> Self {
        Self {
            controls: ControlKind::UdpBind(control_limit),
            ..Self::new(limit)
        }
    }

    fn is_partial(&self) -> bool {
        self.header_len != 0 || self.remaining != 0
    }

    fn decode_with_buf<'a>(
        &mut self,
        mut data: &'a [u8],
        mut receive: impl FnMut(u64, DecodedValue<'a, B>) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        while !data.is_empty() {
            if self.remaining == 0 {
                if self.header_len == 0
                    && let Ok((kind, type_len)) = varint::decode(data)
                    && let Ok((length, len_len)) = varint::decode(&data[type_len..])
                {
                    let header_len = type_len + len_len;
                    let limit = self.limit_for_kind(kind);
                    if let Some(limit) = limit
                        && length > limit as u64
                    {
                        return Err(DecodeError::TooLarge { length, max: limit });
                    }
                    data = &data[header_len..];
                    if length <= data.len() as u64 {
                        let len = length as usize;
                        let (value, rest) = data.split_at(len);
                        data = rest;
                        if limit.is_some() {
                            receive(kind, DecodedValue::Borrowed(value))?;
                        }
                        continue;
                    }
                    self.kind = kind;
                    self.remaining = length - data.len() as u64;
                    self.value = limit.map(|_| {
                        let mut value = B::with_cap(length as usize);
                        value.extend_bytes(data);
                        value
                    });
                    return Ok(());
                }

                self.header[self.header_len] = data[0];
                self.header_len += 1;
                data = &data[1..];
                let Ok((kind, type_len)) = varint::decode(&self.header[..self.header_len]) else {
                    continue;
                };
                let Ok((length, _)) = varint::decode(&self.header[type_len..self.header_len])
                else {
                    continue;
                };
                self.header_len = 0;
                self.remaining = length;
                self.kind = kind;
                let limit = self.limit_for_kind(kind);
                self.value = if let Some(limit) = limit {
                    if length > limit as u64 {
                        return Err(DecodeError::TooLarge { length, max: limit });
                    }
                    Some(B::with_cap(length as usize))
                } else {
                    None
                };
                if length == 0
                    && let Some(value) = self.value.take()
                {
                    receive(self.kind, DecodedValue::Owned(value))?;
                }
                continue;
            }
            let (rest, complete) = self.consume_value(data);
            data = rest;
            if let Some(value) = complete {
                receive(self.kind, DecodedValue::Owned(value))?;
            }
        }
        Ok(())
    }

    fn consume_value<'a>(&mut self, data: &'a [u8]) -> (&'a [u8], Option<B>) {
        let take = self.remaining.min(data.len() as u64) as usize;
        let (chunk, rest) = data.split_at(take);
        if let Some(value) = &mut self.value {
            value.extend_bytes(chunk);
        }
        self.remaining -= take as u64;
        let complete = if self.remaining == 0 {
            self.value.take()
        } else {
            None
        };
        (rest, complete)
    }

    #[inline]
    fn limit_for_kind(&self, kind: u64) -> Option<usize> {
        match (kind, self.controls) {
            (CAPSULE_DATAGRAM, _) => Some(self.limit),
            (
                CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST | CAPSULE_ROUTE_ADVERTISEMENT,
                ControlKind::Ip(limit),
            ) => Some(limit),
            (
                CAPSULE_COMPRESSION_ASSIGN | CAPSULE_COMPRESSION_ACK | CAPSULE_COMPRESSION_CLOSE,
                ControlKind::UdpBind(limit),
            ) => Some(limit),
            _ => None,
        }
    }
}

/// A bounded DATAGRAM decoder that skips other capsule values without buffering.
pub struct DatagramCapsules {
    inner: DatagramCapsulesCore<Vec<u8>>,
}

impl DatagramCapsules {
    /// Limit the complete DATAGRAM value, including its Context ID.
    pub fn new(limit: usize) -> Self {
        Self {
            inner: DatagramCapsulesCore::new(limit),
        }
    }

    pub(super) fn with_ip_controls(limit: usize, control_limit: usize) -> Self {
        Self {
            inner: DatagramCapsulesCore::with_ip_controls(limit, control_limit),
        }
    }

    pub(crate) fn with_udp_bind_controls(limit: usize, control_limit: usize) -> Self {
        Self {
            inner: DatagramCapsulesCore::with_udp_bind_controls(limit, control_limit),
        }
    }

    /// Whether an end-of-stream here would truncate a capsule.
    pub fn is_partial(&self) -> bool {
        self.inner.is_partial()
    }

    /// Feed a stream chunk and return complete HTTP Datagram payloads.
    pub fn decode(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
        let mut datagrams = Vec::new();
        self.decode_with(data, |_, value| {
            datagrams.push(value);
            Ok(())
        })?;
        Ok(datagrams)
    }

    pub fn decode_with(
        &mut self,
        data: &[u8],
        mut receive: impl FnMut(u64, Vec<u8>) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        self.decode_cow_with(data, |kind, value| receive(kind, value.into_owned()))
    }

    /// Feed a stream chunk, borrowing complete capsules straight from `data`
    /// and allocating only when a capsule value straddles chunk boundaries.
    pub fn decode_slices_with(
        &mut self,
        data: &[u8],
        mut receive: impl FnMut(u64, &[u8]) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        self.decode_cow_with(data, |kind, value| receive(kind, value.as_ref()))
    }

    /// Feed a stream chunk, yielding borrowed slices for complete in-chunk
    /// capsules and owned buffers only when a capsule spans chunks.
    pub fn decode_cow_with<'a>(
        &mut self,
        data: &'a [u8],
        mut receive: impl FnMut(u64, Cow<'a, [u8]>) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        self.inner.decode_with_buf(data, |kind, value| {
            receive(
                kind,
                match value {
                    DecodedValue::Borrowed(slice) => Cow::Borrowed(slice),
                    DecodedValue::Owned(vec) => Cow::Owned(vec),
                },
            )
        })
    }

    #[cfg(kani)]
    #[inline]
    pub(crate) fn limit_for_kind(&self, kind: u64) -> Option<usize> {
        self.inner.limit_for_kind(kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::encoder;

    #[test]
    fn datagrams_survive_every_input_split_and_unknown_capsules() {
        let mut wire = vec![0x20, 3, 7, 8, 9];
        encoder::encode_datagram_context_zero(b"first", &mut wire);
        wire.extend_from_slice(&[0x21, 0]);
        encoder::encode_datagram_context_zero(b"second", &mut wire);
        for split in 0..=wire.len() {
            let mut decoder = DatagramCapsules::new(64);
            let mut packets = decoder.decode(&wire[..split]).unwrap();
            packets.extend(decoder.decode(&wire[split..]).unwrap());
            assert_eq!(packets, [b"\0first".to_vec(), b"\0second".to_vec()]);
            assert!(!decoder.is_partial());

            let mut slice_decoder = DatagramCapsules::new(64);
            let mut slice_packets = Vec::new();
            slice_decoder
                .decode_slices_with(&wire[..split], |_, payload| {
                    slice_packets.push(payload.to_vec());
                    Ok(())
                })
                .unwrap();
            slice_decoder
                .decode_slices_with(&wire[split..], |_, payload| {
                    slice_packets.push(payload.to_vec());
                    Ok(())
                })
                .unwrap();
            assert_eq!(slice_packets, packets);
            assert!(!slice_decoder.is_partial());
        }
    }

    #[test]
    fn unknown_huge_values_are_skipped_without_buffering() {
        let mut decoder = DatagramCapsules::new(8);
        let mut header = vec![0x20];
        varint::encode_to_vec(varint::MAX_VALUE, &mut header).unwrap();
        assert!(decoder.decode(&header).unwrap().is_empty());
        for _ in 0..32 {
            assert!(decoder.decode(&[0xaa; 1024]).unwrap().is_empty());
        }
        assert!(decoder.inner.value.is_none());
        assert!(decoder.is_partial());
        assert_eq!(decoder.inner.header_len, 0);
    }

    #[test]
    fn oversized_datagram_is_rejected_from_its_header() {
        let mut decoder = DatagramCapsules::new(8);
        assert_eq!(
            decoder.decode(&[0, 9]).unwrap_err(),
            DecodeError::TooLarge { length: 9, max: 8 }
        );
        assert!(decoder.inner.value.is_none());
    }

    #[test]
    fn large_unknown_values_and_grease_resume_datagrams_with_bounded_state() {
        let payload = b"\0packet";
        let mut wire = Vec::new();
        // Exercise all type varint widths, zero-length GREASE, and malformed
        // IP-only controls (which have no semantics for CONNECT-UDP).
        for (kind, length) in [
            (0x20, 70_000),
            (0x21, 0),
            (0x40, 3),
            (1 << 20, 2),
            (varint::MAX_VALUE, 1),
            (1, 3),
            (2, 3),
            (3, 3),
        ] {
            encoder::encode(
                &super::super::CapsuleFrame::Unknown {
                    capsule_type: kind,
                    value: vec![0xff; length],
                },
                &mut wire,
            );
        }
        encoder::encode_datagram(payload, &mut wire);
        for chunk_size in [1, 2, 3, 7, 16, 997, 16_384, wire.len()] {
            let mut decoder = DatagramCapsules::new(payload.len());
            let mut packets = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                packets.extend(decoder.decode(chunk).unwrap());
                assert!(decoder.inner.header_len <= decoder.inner.header.len());
                if let Some(value) = &decoder.inner.value {
                    assert_eq!(decoder.inner.kind, CAPSULE_DATAGRAM);
                    assert!(value.capacity() <= payload.len());
                }
            }
            assert_eq!(packets, [payload.to_vec()]);
            assert!(!decoder.is_partial());
        }
    }

    #[test]
    fn every_partial_unknown_header_or_value_is_truncated() {
        let mut wire = Vec::new();
        // Force the longest possible header, including a non-minimal length
        // encoding, so every incremental header boundary is covered.
        varint::encode_to_vec(varint::MAX_VALUE, &mut wire).unwrap();
        wire.extend_from_slice(&[0xc0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3]);
        for end in 0..=wire.len() {
            let mut decoder = DatagramCapsules::new(1);
            for byte in &wire[..end] {
                assert!(decoder.decode(&[*byte]).unwrap().is_empty());
                assert!(decoder.inner.value.is_none());
            }
            assert_eq!(decoder.is_partial(), end != 0 && end != wire.len());
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn production_capsule_split() {
    // The parser already consumed a header and one body byte. Check a split
    // before either remaining byte, with the next frame in the same slice.
    let payload: [u8; 2] = kani::any();
    let tail = [payload[0], payload[1], 0xaa];
    let mut decoder = DatagramCapsules::new(3);
    let mut buffer = Vec::with_capacity(3);
    buffer.push(7);
    decoder.inner.value = Some(buffer);
    decoder.inner.remaining = 2;
    let split: usize = kani::any();
    kani::assume(split < 2);
    let (rest, value) = decoder.inner.consume_value(&tail[..split]);
    assert!(rest.is_empty() && value.is_none());
    let (rest, value) = decoder.inner.consume_value(&tail[split..]);
    assert_eq!(rest, &[0xaa]);
    assert_eq!(value.unwrap().as_slice(), [7, payload[0], payload[1]]);
    assert!(!decoder.is_partial());
}

#[cfg(kani)]
#[kani::proof]
fn production_ip_control_limits() {
    use super::ip::MAX_ADDRESS_REQUEST_SIZE;
    let payload: usize = kani::any();
    let decoder = DatagramCapsules::with_ip_controls(payload, MAX_ADDRESS_REQUEST_SIZE);
    let kind: u64 = kani::any();
    let allowed = decoder.limit_for_kind(kind);
    match kind {
        CAPSULE_DATAGRAM => assert_eq!(allowed, Some(payload)),
        CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST | CAPSULE_ROUTE_ADVERTISEMENT => {
            assert_eq!(allowed, Some(16 * 1024));
        }
        _ => {
            assert!(allowed.is_none());
        }
    }
}

#[cfg(kani)]
struct FixedValueBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

#[cfg(kani)]
impl<const N: usize> FixedValueBuf<N> {
    fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

#[cfg(kani)]
impl<const N: usize> ValueBuffer for FixedValueBuf<N> {
    fn with_cap(cap: usize) -> Self {
        assert!(cap <= N);
        Self {
            data: [0u8; N],
            len: 0,
        }
    }

    fn extend_bytes(&mut self, data: &[u8]) {
        match data.len() {
            0 => {}
            1 => {
                assert!(self.len < N);
                self.data[self.len] = data[0];
                self.len += 1;
            }
            2 => {
                assert!(self.len + 2 <= N);
                self.data[self.len] = data[0];
                self.data[self.len + 1] = data[1];
                self.len += 2;
            }
            _ => panic!(),
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(3)]
fn production_datagram_capsules_full_split() {
    let is_datagram: bool = kani::any();
    let capsule_type: u8 = if is_datagram {
        CAPSULE_DATAGRAM as u8
    } else {
        let t: u8 = kani::any();
        kani::assume((0x20..=0x3f).contains(&t));
        t
    };
    let p0: u8 = kani::any();
    let p1: u8 = kani::any();
    let limit: usize = kani::any();
    kani::assume(limit <= 2);
    let split: usize = kani::any();
    kani::assume(split <= 4);

    let wire = [capsule_type, 2, p0, p1];
    let mut dec = DatagramCapsulesCore::<FixedValueBuf<2>>::new(limit);
    let mut out_count = 0usize;
    let mut on_frame = |kind: u64, value: DecodedValue<'_, FixedValueBuf<2>>| {
        assert!(kind == CAPSULE_DATAGRAM);
        let slice = match &value {
            DecodedValue::Borrowed(s) => *s,
            DecodedValue::Owned(b) => b.as_slice(),
        };
        assert!(slice.len() == 2 && slice[0] == p0 && slice[1] == p1);
        out_count += 1;
        Ok(())
    };

    let first = dec.decode_with_buf(&wire[..split], &mut on_frame);
    if is_datagram && 2 > limit && split >= 2 {
        assert!(matches!(
            first,
            Err(DecodeError::TooLarge { length: 2, max }) if max == limit
        ));
        return;
    }
    assert!(first.is_ok());
    assert!(dec.header_len <= dec.header.len());
    assert!(dec.is_partial() == (split > 0 && split < 4));
    if !is_datagram {
        assert!(dec.value.is_none());
    }

    let second = dec.decode_with_buf(&wire[split..], &mut on_frame);
    if is_datagram && 2 > limit {
        assert!(matches!(
            second,
            Err(DecodeError::TooLarge { length: 2, max }) if max == limit
        ));
        return;
    }
    if second.is_err() {
        panic!();
    }
    assert!(dec.header_len <= dec.header.len());
    assert!(!dec.is_partial());
    assert!(out_count == usize::from(is_datagram));
    if !is_datagram {
        assert!(dec.value.is_none());
    }
}
