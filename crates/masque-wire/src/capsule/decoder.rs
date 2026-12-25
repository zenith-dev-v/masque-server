// Incremental capsule TLV decoder.
//
// Handles partial reads from an HTTP/3 stream: accumulates bytes and yields
// zero or more CapsuleFrame values per `decode` call.

use super::*;
use crate::varint;

/// Error from the capsule decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Not enough data yet — feed more bytes and retry.
    Incomplete,
    /// The capsule value could not be parsed.
    Malformed(String),
    /// The declared capsule value exceeds the configured memory bound.
    TooLarge { length: u64, max: usize },
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Incomplete => write!(f, "incomplete capsule data"),
            DecodeError::Malformed(msg) => write!(f, "malformed capsule: {msg}"),
            DecodeError::TooLarge { length, max } => {
                write!(f, "capsule value is {length} bytes, limit is {max}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameSplitError {
    Incomplete,
    Overflow,
    TooLarge { length: u64, max: usize },
}

impl FrameSplitError {
    fn into_decode_error(self) -> DecodeError {
        match self {
            Self::Incomplete => DecodeError::Incomplete,
            Self::Overflow => DecodeError::Malformed("capsule length overflows usize".into()),
            Self::TooLarge { length, max } => DecodeError::TooLarge { length, max },
        }
    }
}

trait CapsuleBuffer {
    fn len(&self) -> usize;
    fn as_slice(&self) -> &[u8];
    fn extend_bytes(&mut self, data: &[u8]);
    fn compact_prefix(&mut self, consumed: usize);
}

impl CapsuleBuffer for Vec<u8> {
    fn len(&self) -> usize {
        Vec::len(self)
    }

    fn as_slice(&self) -> &[u8] {
        Vec::as_slice(self)
    }

    fn extend_bytes(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }

    fn compact_prefix(&mut self, consumed: usize) {
        let remaining = self.len() - consumed;
        if remaining > 0 {
            self.copy_within(consumed.., 0);
        }
        self.truncate(remaining);
    }
}

fn compact_buffer_if_needed<B: CapsuleBuffer>(
    buf: &mut B,
    consumed: &mut usize,
    compact_threshold: usize,
) {
    // Drop the already-decoded prefix before appending, rather than
    // memmoving the remainder after every single capsule.
    if *consumed > 0 && (*consumed >= compact_threshold || *consumed == buf.len()) {
        buf.compact_prefix(*consumed);
        *consumed = 0;
    }
}

fn decode_raw_into<B: CapsuleBuffer>(
    buf: &mut B,
    consumed: &mut usize,
    max_capsule_size: usize,
    data: &[u8],
    compact_threshold: usize,
    mut on_frame: impl FnMut(u64, &[u8]),
) -> Result<(), FrameSplitError> {
    compact_buffer_if_needed(buf, consumed, compact_threshold);
    buf.extend_bytes(data);

    loop {
        match try_split_one_frame(&buf.as_slice()[*consumed..], max_capsule_size) {
            Ok((capsule_type, value, step)) => {
                on_frame(capsule_type, value);
                *consumed += step;
            }
            Err(FrameSplitError::Incomplete) => break,
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

/// Incremental capsule decoder.
pub struct CapsuleDecoder {
    buf: Vec<u8>,
    /// Bytes at the front of `buf` that have already been decoded.
    consumed: usize,
    max_capsule_size: usize,
}

/// Compact `buf` once the decoded prefix grows past this many bytes, so a long
/// stream neither memmoves after every capsule nor grows without bound.
const COMPACT_THRESHOLD: usize = 16 * 1024;
const DEFAULT_MAX_CAPSULE_SIZE: usize = 1024 * 1024;

impl CapsuleDecoder {
    pub fn new() -> Self {
        Self::with_max_capsule_size(DEFAULT_MAX_CAPSULE_SIZE)
    }

    /// Build a decoder that rejects a capsule before buffering a value larger
    /// than `max_capsule_size`.
    pub fn with_max_capsule_size(max_capsule_size: usize) -> Self {
        Self {
            buf: Vec::new(),
            consumed: 0,
            max_capsule_size,
        }
    }

    /// Feed data into the decoder and try to extract complete capsules.
    ///
    /// Returns a list of decoded frames. `Incomplete` data is buffered
    /// internally and will be re-tried on the next call.
    pub fn decode(&mut self, data: &[u8]) -> Result<Vec<CapsuleFrame>, DecodeError> {
        self.decode_with_compact_threshold(data, COMPACT_THRESHOLD)
    }

    fn compact_if_needed(&mut self, compact_threshold: usize) {
        compact_buffer_if_needed(&mut self.buf, &mut self.consumed, compact_threshold);
    }

    pub(crate) fn decode_with_compact_threshold(
        &mut self,
        data: &[u8],
        compact_threshold: usize,
    ) -> Result<Vec<CapsuleFrame>, DecodeError> {
        self.compact_if_needed(compact_threshold);
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();

        loop {
            match try_decode_one(&self.buf[self.consumed..], self.max_capsule_size) {
                Ok((frame, consumed)) => {
                    frames.push(frame);
                    self.consumed += consumed;
                }
                Err(DecodeError::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }

        Ok(frames)
    }

    #[cfg_attr(not(kani), allow(dead_code))]
    pub(crate) fn decode_raw_with_compact_threshold(
        &mut self,
        data: &[u8],
        compact_threshold: usize,
        on_frame: impl FnMut(u64, &[u8]),
    ) -> Result<(), FrameSplitError> {
        decode_raw_into(
            &mut self.buf,
            &mut self.consumed,
            self.max_capsule_size,
            data,
            compact_threshold,
            on_frame,
        )
    }

    /// Returns the number of buffered bytes not yet decoded.
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.consumed
    }
}

impl Default for CapsuleDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Try to split one capsule TLV from `buf` without allocating or formatting errors.
/// Returns `(capsule_type, value_slice, bytes_consumed)`.
pub(crate) fn try_split_one_frame(
    buf: &[u8],
    max_capsule_size: usize,
) -> Result<(u64, &[u8], usize), FrameSplitError> {
    // Parse Type varint
    let (capsule_type, tlen) = varint::decode(buf).map_err(|_| FrameSplitError::Incomplete)?;

    // Parse Length varint
    let (length, llen) = varint::decode(&buf[tlen..]).map_err(|_| FrameSplitError::Incomplete)?;

    if length > max_capsule_size as u64 {
        return Err(FrameSplitError::TooLarge {
            length,
            max: max_capsule_size,
        });
    }

    let header_len = tlen + llen;
    let total_len = header_len
        .checked_add(length as usize)
        .ok_or(FrameSplitError::Overflow)?;

    if buf.len() < total_len {
        return Err(FrameSplitError::Incomplete);
    }

    Ok((capsule_type, &buf[header_len..total_len], total_len))
}

/// Try to decode one capsule from `buf`. Returns `(frame, bytes_consumed)`.
pub(crate) fn try_decode_one(
    buf: &[u8],
    max_capsule_size: usize,
) -> Result<(CapsuleFrame, usize), DecodeError> {
    let (capsule_type, value, total_len) =
        try_split_one_frame(buf, max_capsule_size).map_err(FrameSplitError::into_decode_error)?;
    let frame = parse_capsule_value(capsule_type, value)?;
    Ok((frame, total_len))
}

/// Interpret the capsule value bytes based on the type.
pub(super) fn parse_capsule_value(
    capsule_type: u64,
    value: &[u8],
) -> Result<CapsuleFrame, DecodeError> {
    match capsule_type {
        CAPSULE_DATAGRAM => Ok(CapsuleFrame::Datagram(value.to_vec())),

        CAPSULE_ADDRESS_ASSIGN => {
            let addrs = parse_assigned_addresses(value)?;
            Ok(CapsuleFrame::AddressAssign(addrs))
        }

        CAPSULE_ADDRESS_REQUEST => {
            let addrs = parse_requested_addresses(value)?;
            Ok(CapsuleFrame::AddressRequest(addrs))
        }

        CAPSULE_ROUTE_ADVERTISEMENT => {
            let ranges = parse_address_ranges(value)?;
            Ok(CapsuleFrame::RouteAdvertisement(ranges))
        }

        CAPSULE_COMPRESSION_ASSIGN => Ok(CapsuleFrame::CompressionAssign(
            parse_compression_assign(value)?,
        )),

        CAPSULE_COMPRESSION_ACK => Ok(CapsuleFrame::CompressionAck(parse_nonzero_context_id(
            value,
            "COMPRESSION_ACK",
        )?)),

        CAPSULE_COMPRESSION_CLOSE => Ok(CapsuleFrame::CompressionClose(parse_nonzero_context_id(
            value,
            "COMPRESSION_CLOSE",
        )?)),

        _ => Ok(CapsuleFrame::Unknown {
            capsule_type,
            value: value.to_vec(),
        }),
    }
}

/// Parse a `COMPRESSION_ASSIGN` value without allocating error strings.
pub(crate) fn decode_compression_assign_payload(
    buf: &[u8],
) -> Result<CompressionAssign, &'static str> {
    let (context_id, rlen) =
        varint::decode(buf).map_err(|_| "truncated COMPRESSION_ASSIGN context_id")?;
    if context_id == 0 {
        return Err("COMPRESSION_ASSIGN context_id must be nonzero");
    }
    let rest = &buf[rlen..];
    let (&ip_version, addr_and_port) = rest
        .split_first()
        .ok_or("missing COMPRESSION_ASSIGN ip_version")?;
    let target = match ip_version {
        0 => {
            if !addr_and_port.is_empty() {
                return Err("trailing bytes after uncompressed COMPRESSION_ASSIGN");
            }
            CompressionTarget::Uncompressed
        }
        4 => {
            if addr_and_port.len() != 6 {
                return Err("invalid IPv4 COMPRESSION_ASSIGN length");
            }
            let ip = Ipv4Addr::new(
                addr_and_port[0],
                addr_and_port[1],
                addr_and_port[2],
                addr_and_port[3],
            );
            let port = u16::from_be_bytes([addr_and_port[4], addr_and_port[5]]);
            CompressionTarget::V4(ip, port)
        }
        6 => {
            if addr_and_port.len() != 18 {
                return Err("invalid IPv6 COMPRESSION_ASSIGN length");
            }
            let octets: [u8; 16] = addr_and_port[..16].try_into().unwrap();
            let port = u16::from_be_bytes([addr_and_port[16], addr_and_port[17]]);
            CompressionTarget::V6(Ipv6Addr::from(octets), port)
        }
        _ => return Err("invalid COMPRESSION_ASSIGN ip_version"),
    };
    Ok(CompressionAssign { context_id, target })
}

/// Parse a `COMPRESSION_ASSIGN` capsule payload (`Context ID || IP Version || [IP || Port]`).
fn parse_compression_assign(buf: &[u8]) -> Result<CompressionAssign, DecodeError> {
    decode_compression_assign_payload(buf).map_err(|msg| DecodeError::Malformed(msg.into()))
}

/// Parse a nonzero `Context ID` varint filling the exact slice without allocating.
#[cfg_attr(not(kani), allow(dead_code))]
pub(crate) fn decode_nonzero_context_id_payload(buf: &[u8]) -> Option<u64> {
    let (context_id, rlen) = varint::decode(buf).ok()?;
    (rlen == buf.len() && context_id != 0).then_some(context_id)
}

/// Parse a `COMPRESSION_ACK` or `COMPRESSION_CLOSE` payload (`Context ID` varint, exact length).
fn parse_nonzero_context_id(buf: &[u8], name: &str) -> Result<u64, DecodeError> {
    let (context_id, rlen) =
        varint::decode(buf).map_err(|_| DecodeError::Malformed(format!("truncated {name}")))?;
    if rlen != buf.len() {
        return Err(DecodeError::Malformed(format!("trailing bytes in {name}")));
    }
    if context_id == 0 {
        return Err(DecodeError::Malformed(format!(
            "{name} context_id must be nonzero"
        )));
    }
    Ok(context_id)
}

/// Parse an ADDRESS_REQUEST and its request-specific field constraints.
fn parse_requested_addresses(value: &[u8]) -> Result<Vec<RequestedAddress>, DecodeError> {
    let addresses = parse_assigned_addresses(value)?;
    if addresses.is_empty() {
        return Err(DecodeError::Malformed("empty ADDRESS_REQUEST".into()));
    }
    if addresses.iter().any(|address| address.request_id == 0) {
        return Err(DecodeError::Malformed(
            "zero ADDRESS_REQUEST identifier".into(),
        ));
    }
    Ok(addresses)
}

/// Parse ADDRESS_ASSIGN / ADDRESS_REQUEST value.
fn parse_assigned_addresses(mut buf: &[u8]) -> Result<Vec<AssignedAddress>, DecodeError> {
    let mut addrs = Vec::new();

    while !buf.is_empty() {
        let (request_id, rlen) = varint::decode(buf)
            .map_err(|_| DecodeError::Malformed("truncated request_id".into()))?;
        buf = &buf[rlen..];

        if buf.is_empty() {
            return Err(DecodeError::Malformed("missing ip_version".into()));
        }
        let ip_version = buf[0];
        buf = &buf[1..];

        let (ip, addr_len) = match ip_version {
            4 => {
                if buf.len() < 4 {
                    return Err(DecodeError::Malformed("truncated IPv4".into()));
                }
                let addr = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                (IpAddress::V4(addr), 4)
            }
            6 => {
                if buf.len() < 16 {
                    return Err(DecodeError::Malformed("truncated IPv6".into()));
                }
                let octets: [u8; 16] = buf[..16].try_into().unwrap();
                (IpAddress::V6(Ipv6Addr::from(octets)), 16)
            }
            v => {
                return Err(DecodeError::Malformed(format!("invalid ip_version: {v}")));
            }
        };
        buf = &buf[addr_len..];

        if buf.is_empty() {
            return Err(DecodeError::Malformed("missing prefix_len".into()));
        }
        let prefix_len = buf[0];
        buf = &buf[1..];

        let valid_prefix = match ip {
            IpAddress::V4(ip) => {
                prefix_len <= 32
                    && (prefix_len == 32 || u32::from(ip) & (u32::MAX >> prefix_len) == 0)
            }
            IpAddress::V6(ip) => {
                prefix_len <= 128
                    && (prefix_len == 128 || u128::from(ip) & (u128::MAX >> prefix_len) == 0)
            }
        };
        if !valid_prefix {
            return Err(DecodeError::Malformed("invalid address prefix".into()));
        }

        addrs.push(AssignedAddress {
            request_id,
            ip,
            prefix_len,
        });
    }

    Ok(addrs)
}

/// Parse ROUTE_ADVERTISEMENT value.
fn parse_address_ranges(mut buf: &[u8]) -> Result<Vec<IpAddressRange>, DecodeError> {
    let mut ranges = Vec::new();
    let mut previous = None;

    while !buf.is_empty() {
        if buf.is_empty() {
            return Err(DecodeError::Malformed("missing ip_version".into()));
        }
        let ip_version = buf[0];
        buf = &buf[1..];

        let (start, end, addr_len) = match ip_version {
            4 => {
                if buf.len() < 8 {
                    return Err(DecodeError::Malformed("truncated IPv4 range".into()));
                }
                let start = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let end = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                (IpAddress::V4(start), IpAddress::V4(end), 8)
            }
            6 => {
                if buf.len() < 32 {
                    return Err(DecodeError::Malformed("truncated IPv6 range".into()));
                }
                let start: [u8; 16] = buf[..16].try_into().unwrap();
                let end: [u8; 16] = buf[16..32].try_into().unwrap();
                (
                    IpAddress::V6(Ipv6Addr::from(start)),
                    IpAddress::V6(Ipv6Addr::from(end)),
                    32,
                )
            }
            v => {
                return Err(DecodeError::Malformed(format!("invalid ip_version: {v}")));
            }
        };
        buf = &buf[addr_len..];

        if buf.is_empty() {
            return Err(DecodeError::Malformed("missing ip_protocol".into()));
        }
        let ip_protocol = buf[0];
        buf = &buf[1..];

        let (start_value, end_value) = match (&start, &end) {
            (IpAddress::V4(start), IpAddress::V4(end)) => {
                (u128::from(u32::from(*start)), u128::from(u32::from(*end)))
            }
            (IpAddress::V6(start), IpAddress::V6(end)) => (u128::from(*start), u128::from(*end)),
            _ => unreachable!("range endpoints use the same wire IP version"),
        };
        // RFC 9484 section 4.7.3 orders ranges by version, protocol,
        // then disjoint addresses. Comparing adjacent entries is sufficient.
        if start_value > end_value
            || previous.is_some_and(|(version, protocol, end)| {
                (version, protocol) > (ip_version, ip_protocol)
                    || ((version, protocol) == (ip_version, ip_protocol) && end >= start_value)
            })
        {
            return Err(DecodeError::Malformed(
                "invalid route range ordering".into(),
            ));
        }
        previous = Some((ip_version, ip_protocol, end_value));

        ranges.push(IpAddressRange {
            start,
            end,
            ip_protocol,
        });
    }

    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::encoder;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // ── Round-trip tests ──────────────────────────────────────────────

    #[test]
    fn roundtrip_datagram() {
        let original = CapsuleFrame::Datagram(vec![1, 2, 3, 4, 5]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn roundtrip_empty_datagram() {
        let original = CapsuleFrame::Datagram(vec![]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_address_assign_v4() {
        let original = CapsuleFrame::AddressAssign(vec![AssignedAddress {
            request_id: 1,
            ip: IpAddress::V4(Ipv4Addr::new(10, 89, 0, 1)),
            prefix_len: 32,
        }]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_address_assign_v6() {
        let addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let original = CapsuleFrame::AddressAssign(vec![AssignedAddress {
            request_id: 0,
            ip: IpAddress::V6(addr),
            prefix_len: 128,
        }]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_address_assign_empty() {
        let original = CapsuleFrame::AddressAssign(vec![]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_address_request() {
        let original = CapsuleFrame::AddressRequest(vec![AssignedAddress {
            request_id: 42,
            ip: IpAddress::V4(Ipv4Addr::UNSPECIFIED),
            prefix_len: 32,
        }]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_route_advertisement_v4() {
        let original = CapsuleFrame::RouteAdvertisement(vec![IpAddressRange {
            start: IpAddress::V4(Ipv4Addr::new(0, 0, 0, 0)),
            end: IpAddress::V4(Ipv4Addr::new(255, 255, 255, 255)),
            ip_protocol: 0,
        }]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_route_advertisement_v6() {
        let original = CapsuleFrame::RouteAdvertisement(vec![IpAddressRange {
            start: IpAddress::V6(Ipv6Addr::UNSPECIFIED),
            end: IpAddress::V6(Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            )),
            ip_protocol: 0,
        }]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_multiple_addresses() {
        let original = CapsuleFrame::AddressAssign(vec![
            AssignedAddress {
                request_id: 1,
                ip: IpAddress::V4(Ipv4Addr::new(10, 0, 0, 0)),
                prefix_len: 24,
            },
            AssignedAddress {
                request_id: 2,
                ip: IpAddress::V6(Ipv6Addr::LOCALHOST),
                prefix_len: 128,
            },
        ]);
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    #[test]
    fn roundtrip_unknown_capsule() {
        let original = CapsuleFrame::Unknown {
            capsule_type: 0xff,
            value: vec![0xaa, 0xbb],
        };
        let mut wire = Vec::new();
        encoder::encode(&original, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![original]);
    }

    // ── Incremental decoding ──────────────────────────────────────────

    #[test]
    fn incremental_byte_at_a_time() {
        let frame = CapsuleFrame::Datagram(vec![0xca, 0xfe]);
        let mut wire = Vec::new();
        encoder::encode(&frame, &mut wire);

        let mut dec = CapsuleDecoder::new();

        // Feed one byte at a time; should get Incomplete until the last byte
        for &b in &wire[..wire.len() - 1] {
            let frames = dec.decode(&[b]).unwrap();
            assert!(frames.is_empty(), "got frame too early");
        }

        let frames = dec.decode(&wire[wire.len() - 1..]).unwrap();
        assert_eq!(frames, vec![frame]);
        assert_eq!(dec.buffered(), 0);
    }

    #[test]
    fn multiple_capsules_in_one_chunk() {
        let f1 = CapsuleFrame::Datagram(vec![1]);
        let f2 = CapsuleFrame::Datagram(vec![2]);
        let f3 = CapsuleFrame::Datagram(vec![3]);

        let mut wire = Vec::new();
        encoder::encode(&f1, &mut wire);
        encoder::encode(&f2, &mut wire);
        encoder::encode(&f3, &mut wire);

        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&wire).unwrap();
        assert_eq!(frames, vec![f1, f2, f3]);
    }

    #[test]
    fn split_across_two_chunks() {
        let f1 = CapsuleFrame::Datagram(vec![0xaa; 10]);
        let f2 = CapsuleFrame::Datagram(vec![0xbb; 10]);

        let mut wire = Vec::new();
        encoder::encode(&f1, &mut wire);
        encoder::encode(&f2, &mut wire);

        let mid = wire.len() / 2;
        let mut dec = CapsuleDecoder::new();

        let frames1 = dec.decode(&wire[..mid]).unwrap();
        let frames2 = dec.decode(&wire[mid..]).unwrap();

        let mut all = frames1;
        all.extend(frames2);
        assert_eq!(all, vec![f1, f2]);
    }

    #[test]
    fn empty_input_returns_empty() {
        let mut dec = CapsuleDecoder::new();
        let frames = dec.decode(&[]).unwrap();
        assert!(frames.is_empty());
    }

    // ── Error cases ───────────────────────────────────────────────────

    #[test]
    fn malformed_address_bad_ip_version() {
        // Construct a capsule with type=ADDRESS_ASSIGN, invalid ip_version=3
        let mut wire = Vec::new();
        crate::varint::encode_to_vec(CAPSULE_ADDRESS_ASSIGN, &mut wire).unwrap();
        // value: request_id=0, ip_version=3 (invalid), ... truncated
        let value = vec![0x00, 3];
        crate::varint::encode_to_vec(value.len() as u64, &mut wire).unwrap();
        wire.extend_from_slice(&value);

        let mut dec = CapsuleDecoder::new();
        let result = dec.decode(&wire);
        assert!(matches!(result, Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn malformed_address_truncated_ipv4() {
        let mut wire = Vec::new();
        crate::varint::encode_to_vec(CAPSULE_ADDRESS_ASSIGN, &mut wire).unwrap();
        // request_id=0, ip_version=4, but only 2 bytes of address
        let value = vec![0x00, 4, 10, 0];
        crate::varint::encode_to_vec(value.len() as u64, &mut wire).unwrap();
        wire.extend_from_slice(&value);

        let mut dec = CapsuleDecoder::new();
        let result = dec.decode(&wire);
        assert!(matches!(result, Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn malformed_route_bad_ip_version() {
        let mut wire = Vec::new();
        crate::varint::encode_to_vec(CAPSULE_ROUTE_ADVERTISEMENT, &mut wire).unwrap();
        let value = vec![5]; // invalid ip_version
        crate::varint::encode_to_vec(value.len() as u64, &mut wire).unwrap();
        wire.extend_from_slice(&value);

        let mut dec = CapsuleDecoder::new();
        let result = dec.decode(&wire);
        assert!(matches!(result, Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn malformed_route_truncated_v4_range() {
        let mut wire = Vec::new();
        crate::varint::encode_to_vec(CAPSULE_ROUTE_ADVERTISEMENT, &mut wire).unwrap();
        // ip_version=4, but only 4 bytes (need 8 for start+end)
        let value = vec![4, 0, 0, 0, 0];
        crate::varint::encode_to_vec(value.len() as u64, &mut wire).unwrap();
        wire.extend_from_slice(&value);

        let mut dec = CapsuleDecoder::new();
        let result = dec.decode(&wire);
        assert!(matches!(result, Err(DecodeError::Malformed(_))));
    }

    #[test]
    fn declared_value_over_the_limit_is_rejected_from_its_header() {
        let mut wire = Vec::new();
        crate::varint::encode_to_vec(CAPSULE_DATAGRAM, &mut wire).unwrap();
        crate::varint::encode_to_vec(65_000, &mut wire).unwrap();

        let mut decoder = CapsuleDecoder::with_max_capsule_size(1_200);
        assert_eq!(
            decoder.decode(&wire),
            Err(DecodeError::TooLarge {
                length: 65_000,
                max: 1_200,
            })
        );
        assert_eq!(decoder.buffered(), wire.len());
    }
}

#[cfg(kani)]
struct FixedCapsuleBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

#[cfg(kani)]
impl<const N: usize> Default for FixedCapsuleBuf<N> {
    fn default() -> Self {
        Self {
            data: [0u8; N],
            len: 0,
        }
    }
}

#[cfg(kani)]
impl<const N: usize> CapsuleBuffer for FixedCapsuleBuf<N> {
    fn len(&self) -> usize {
        self.len
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }

    fn extend_bytes(&mut self, data: &[u8]) {
        let end = self.len + data.len();
        assert!(end <= N);
        self.data[self.len..end].copy_from_slice(data);
        self.len = end;
    }

    fn compact_prefix(&mut self, consumed: usize) {
        let remaining = self.len - consumed;
        if remaining > 0 {
            self.data.copy_within(consumed..self.len, 0);
        }
        self.len = remaining;
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn production_capsule_decoder_split_and_compaction() {
    let type1: u8 = if kani::any() {
        CAPSULE_DATAGRAM as u8
    } else {
        let t: u8 = kani::any();
        kani::assume((0x20..=0x3f).contains(&t));
        t
    };
    let p1: u8 = kani::any();

    let type2: u8 = if kani::any() {
        CAPSULE_DATAGRAM as u8
    } else {
        let t: u8 = kani::any();
        kani::assume((0x20..=0x3f).contains(&t));
        t
    };

    // Fixed 5-byte two-capsule wire: non-empty 1-byte payload followed by 0-byte payload.
    let wire = [type1, 1, p1, type2, 0];
    let split: usize = kani::any();
    kani::assume(split <= wire.len());
    let threshold: usize = if kani::any() { 3 } else { 4 };

    let mut buf = FixedCapsuleBuf::<5>::default();
    let mut consumed = 0usize;
    let mut count = 0usize;
    let mut got_type = [0u64; 2];
    let mut got_len = [0usize; 2];
    let mut got_byte = [0u8; 2];
    let mut record = |capsule_type: u64, value: &[u8]| {
        assert!(count < 2);
        got_type[count] = capsule_type;
        got_len[count] = value.len();
        if value.len() == 1 {
            got_byte[count] = value[0];
        }
        count += 1;
    };

    let first = decode_raw_into(
        &mut buf,
        &mut consumed,
        2,
        &wire[..split],
        threshold,
        &mut record,
    );
    assert!(first.is_ok());
    assert!(consumed <= buf.len());
    let second = decode_raw_into(
        &mut buf,
        &mut consumed,
        2,
        &wire[split..],
        threshold,
        &mut record,
    );
    assert!(second.is_ok());
    assert!(consumed <= buf.len());
    assert!(buf.len() - consumed == 0);
    assert!(count == 2);

    assert!(got_type[0] == u64::from(type1));
    assert!(got_len[0] == 1);
    assert!(got_byte[0] == p1);
    assert!(got_type[1] == u64::from(type2));
    assert!(got_len[1] == 0);

    compact_buffer_if_needed(&mut buf, &mut consumed, threshold);
    assert!(consumed == 0);
    assert!(buf.len() == 0);
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn production_capsule_decoder_rejects_oversize_header() {
    let capsule_type: u8 = kani::any();
    kani::assume(capsule_type <= 0x3f);
    let max_size: usize = kani::any();
    kani::assume(max_size <= 3);
    let declared_len: u8 = kani::any();
    kani::assume(usize::from(declared_len) > max_size && declared_len <= 63);
    let wire = [capsule_type, declared_len];
    let split: usize = kani::any();
    kani::assume(split < wire.len());

    let mut decoder = CapsuleDecoder::with_max_capsule_size(max_size);
    let prefix = decoder.decode_raw_with_compact_threshold(&wire[..split], 16, |_, _| {
        panic!();
    });
    assert!(prefix.is_ok());
    let err = decoder.decode_raw_with_compact_threshold(&wire[split..], 16, |_, _| {
        panic!();
    });
    assert!(matches!(
        err,
        Err(FrameSplitError::TooLarge { length, max })
            if length == u64::from(declared_len) && max == max_size
    ));
    assert!(decoder.consumed <= decoder.buf.len());
    assert!(decoder.buffered() == wire.len());
}
