//! Minimal, bounded RFC 1035 + EDNS0 DNS wire-format encoder and decoder.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum DNS message size accepted over UDP with EDNS0.
pub const MAX_DNS_UDP_PACKET: usize = 4096;

/// Maximum DNS message size accepted over TCP, DoT, DoH, or DoQ.
pub const MAX_DNS_TCP_MESSAGE: usize = 65_535;

/// Advertised EDNS0 UDP payload size (RFC 6891 / DNS Flag Day 2020).
pub const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1232;

const MAX_DNS_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_COMPRESSION_JUMPS: usize = 64;
const MAX_CNAME_DEPTH: usize = 16;
const MAX_ANSWER_RRS: usize = 256;
const MAX_AUTHORITY_RRS: usize = 64;
const MAX_EXTRACTED_ANSWERS: usize = 64;

const DNS_HEADER_LEN: usize = 12;
const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_SOA: u16 = 6;
const DNS_TYPE_OPT: u16 = 41;

/// Supported DNS query record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Aaaa = 28,
}

/// DNS response status code (`RCODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponseCode {
    NoError,
    FormatError,
    ServerFailure,
    NxDomain,
    NotImplemented,
    Refused,
    Other(u8),
}

impl ResponseCode {
    /// Convert a 4-bit DNS header RCODE value.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NxDomain,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }

    /// Return the numeric DNS RCODE value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormatError => 1,
            Self::ServerFailure => 2,
            Self::NxDomain => 3,
            Self::NotImplemented => 4,
            Self::Refused => 5,
            Self::Other(other) => other,
        }
    }
}

/// Normalize a DNS wire TTL according to RFC 2181 §8.
///
/// If the most significant bit is set, the entire value is treated as `0`
/// rather than masking off the top bit.
#[inline]
#[must_use]
pub const fn normalize_dns_ttl(raw: u32) -> u32 {
    if (raw & 0x8000_0000) != 0 { 0 } else { raw }
}

#[inline]
const fn parse_rr_ttl(bytes: [u8; 4]) -> u32 {
    normalize_dns_ttl(u32::from_be_bytes(bytes))
}

/// Combine Answer-section CNAME TTLs with a valid Authority-section SOA
/// negative TTL per RFC 2308 §2.2/§5.
///
/// CNAME TTLs can only tighten an existing valid SOA negative TTL; without a
/// valid SOA, negative caching is forbidden and this returns `None`.
#[inline]
const fn combine_negative_ttl(cname_min_ttl: Option<u32>, soa_ttl: Option<u32>) -> Option<u32> {
    let Some(soa) = soa_ttl else {
        return None;
    };
    let soa = normalize_dns_ttl(soa);
    match cname_min_ttl {
        Some(cname) => {
            let cname = normalize_dns_ttl(cname);
            if cname < soa { Some(cname) } else { Some(soa) }
        }
        None => Some(soa),
    }
}

/// Return `true` iff normalized lowercase `zone` equals `target` or is a
/// DNS parent zone of `target` on a label boundary (root `.` is `b""`).
#[inline]
fn is_dns_zone_ancestor_of(zone: &[u8], target: &[u8]) -> bool {
    if zone.is_empty() {
        return true;
    }
    if zone.len() > target.len() {
        return false;
    }
    if zone.len() == target.len() {
        return zone == target;
    }
    let boundary = target.len() - zone.len() - 1;
    target[boundary] == b'.' && &target[boundary + 1..] == zone
}

/// Decoded DNS answer payload for one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub rcode: ResponseCode,
    pub truncated: bool,
    pub addresses: Vec<IpAddr>,
    /// Minimum RFC 2181 §8-normalized cache TTL in seconds.
    ///
    /// For negative responses (`NxDomain` or empty `NoError`), this is `Some`
    /// only when a valid RFC 2308 Authority-section `IN SOA` record is present
    /// (tightened by any Answer-section `IN CNAME` TTLs); otherwise `None`.
    pub min_ttl: Option<u32>,
}

/// Failure while encoding or decoding a DNS wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    InvalidName,
    Truncated,
    NotAResponse,
    IdMismatch,
    QuestionMismatch,
    InvalidLabel,
    CompressionLoop,
    CnameLoop,
    InvalidRecord,
    TooManyRecords,
}

impl fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidName => "invalid DNS hostname",
            Self::Truncated => "truncated DNS message",
            Self::NotAResponse => "DNS message is not a response",
            Self::IdMismatch => "DNS response transaction ID mismatch",
            Self::QuestionMismatch => "DNS response question does not match query",
            Self::InvalidLabel => "invalid DNS wire label",
            Self::CompressionLoop => "DNS name compression loop",
            Self::CnameLoop => "DNS CNAME loop or excessive chain depth",
            Self::InvalidRecord => "malformed DNS resource record",
            Self::TooManyRecords => "DNS response exceeds answer record limit",
        };
        f.write_str(message)
    }
}

impl std::error::Error for DnsWireError {}

/// Validate and normalize an ASCII DNS hostname to lowercase without a trailing dot.
pub fn normalize_dns_name(host: &str) -> Result<String, DnsWireError> {
    let bytes = normalize_dns_bytes(host.as_bytes())?;
    Ok(String::from_utf8(bytes).expect("validated ASCII DNS hostname is valid UTF-8"))
}

fn normalize_dns_bytes(host: &[u8]) -> Result<Vec<u8>, DnsWireError> {
    let trimmed = validate_dns_bytes(host)?;
    let mut normalized = Vec::with_capacity(trimmed.len());
    for &byte in trimmed {
        normalized.push(if byte == b'.' {
            b'.'
        } else {
            byte.to_ascii_lowercase()
        });
    }
    Ok(normalized)
}

fn validate_dns_bytes(host: &[u8]) -> Result<&[u8], DnsWireError> {
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.is_empty() {
        return Err(DnsWireError::InvalidName);
    }
    // Each label contributes (1 + len) bytes, and the terminating root adds 1.
    if trimmed.len() + 2 > MAX_DNS_NAME_LEN {
        return Err(DnsWireError::InvalidName);
    }

    let mut label_len = 0usize;
    for &byte in trimmed {
        if byte == b'.' {
            if label_len == 0 || label_len > MAX_LABEL_LEN {
                return Err(DnsWireError::InvalidName);
            }
            label_len = 0;
        } else {
            if !byte.is_ascii_graphic() {
                return Err(DnsWireError::InvalidName);
            }
            label_len += 1;
            if label_len > MAX_LABEL_LEN {
                return Err(DnsWireError::InvalidName);
            }
        }
    }
    if label_len == 0 {
        return Err(DnsWireError::InvalidName);
    }
    Ok(trimmed)
}

/// Encode a single DNS query (`RD=1`, `EDNS0` UDP payload size `1232`) into `out`.
pub fn encode_query(
    id: u16,
    host: &str,
    qtype: RecordType,
    out: &mut Vec<u8>,
) -> Result<(), DnsWireError> {
    let mut buf = [0u8; DNS_HEADER_LEN + MAX_DNS_NAME_LEN + 4 + 11];
    let written = encode_query_into(id, host.as_bytes(), qtype, &mut buf)?;
    out.extend_from_slice(&buf[..written]);
    Ok(())
}

fn encode_query_into(
    id: u16,
    host: &[u8],
    qtype: RecordType,
    out: &mut [u8],
) -> Result<usize, DnsWireError> {
    let trimmed = validate_dns_bytes(host)?;
    let total_len = DNS_HEADER_LEN + trimmed.len() + 2 + 4 + 11;
    if total_len > out.len() {
        return Err(DnsWireError::InvalidName);
    }

    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100_u16.to_be_bytes()); // Standard query, RD=1.
    out[4..6].copy_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
    out[6..8].copy_from_slice(&0_u16.to_be_bytes()); // ANCOUNT
    out[8..10].copy_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    out[10..12].copy_from_slice(&1_u16.to_be_bytes()); // ARCOUNT (EDNS0 OPT)

    let mut pos = DNS_HEADER_LEN;
    let mut label_len_pos = pos;
    pos += 1;
    let mut label_len: u8 = 0;
    for &byte in trimmed {
        if byte == b'.' {
            out[label_len_pos] = label_len;
            label_len_pos = pos;
            pos += 1;
            label_len = 0;
        } else {
            out[pos] = byte.to_ascii_lowercase();
            pos += 1;
            label_len += 1;
        }
    }
    out[label_len_pos] = label_len;
    out[pos] = 0; // Root label.
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&(qtype as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pos += 2;

    // EDNS0 OPT RR (RFC 6891).
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
    pos += 2;
    out[pos..pos + 4].copy_from_slice(&0_u32.to_be_bytes());
    pos += 4;
    out[pos..pos + 2].copy_from_slice(&0_u16.to_be_bytes());
    pos += 2;
    Ok(pos)
}

/// Decode and validate a DNS response against the expected ID, hostname, and record type.
pub fn decode_response(
    packet: &[u8],
    expected_id: u16,
    expected_host: &str,
    expected_qtype: RecordType,
) -> Result<DnsResponse, DnsWireError> {
    decode_response_with_limits(
        packet,
        expected_id,
        expected_host,
        expected_qtype,
        MAX_ANSWER_RRS,
        MAX_EXTRACTED_ANSWERS,
    )
}

struct ResponseHeader {
    id: u16,
    truncated: bool,
    rcode: ResponseCode,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
}

fn parse_response_header(packet: &[u8], expected_id: u16) -> Result<ResponseHeader, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::Truncated);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(DnsWireError::IdMismatch);
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err(DnsWireError::NotAResponse);
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = ResponseCode::from_u8((flags & 0x000F) as u8);

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);

    if qdcount > 1 || (qdcount == 0 && !truncated) {
        return Err(DnsWireError::QuestionMismatch);
    }

    Ok(ResponseHeader {
        id,
        truncated,
        rcode,
        qdcount,
        ancount,
        nscount,
    })
}

fn decode_response_with_limits(
    packet: &[u8],
    expected_id: u16,
    expected_host: &str,
    expected_qtype: RecordType,
    max_answer_rrs: usize,
    max_extracted_answers: usize,
) -> Result<DnsResponse, DnsWireError> {
    let expected_name = normalize_dns_name(expected_host)?;
    let header = parse_response_header(packet, expected_id)?;
    let (id, truncated, rcode, qdcount, ancount, nscount) = (
        header.id,
        header.truncated,
        header.rcode,
        header.qdcount,
        header.ancount,
        header.nscount,
    );

    let mut offset = DNS_HEADER_LEN;
    if qdcount == 0 {
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: true,
            addresses: Vec::new(),
            min_ttl: None,
        });
    }

    // Validate the echoed question when present. A truncated UDP packet may end mid-question.
    match decode_question(packet, offset) {
        Ok((qname, qtype, qclass, next)) => {
            if qname != expected_name || qtype != (expected_qtype as u16) || qclass != DNS_CLASS_IN
            {
                return Err(DnsWireError::QuestionMismatch);
            }
            offset = next;
        }
        Err(DnsWireError::Truncated) if truncated => {
            return Ok(DnsResponse {
                id,
                rcode,
                truncated: true,
                addresses: Vec::new(),
                min_ttl: None,
            });
        }
        Err(error) => return Err(error),
    }

    if truncated {
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: true,
            addresses: Vec::new(),
            min_ttl: None,
        });
    }

    if rcode != ResponseCode::NoError {
        let min_ttl = if rcode == ResponseCode::NxDomain {
            extract_nxdomain_negative_ttl(packet, offset, ancount, nscount, &expected_name)
        } else {
            None
        };
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: false,
            addresses: Vec::new(),
            min_ttl,
        });
    }

    let mut cnames: Vec<(String, String, u32)> = Vec::new();
    let mut records: Vec<(String, IpAddr, u32)> = Vec::new();

    // Fail closed if the answer section exceeds our bounded parser capacity so
    // an incomplete snapshot can never bypass downstream destination CIDR policy.
    let rr_count = check_answer_rr_count(ancount, max_answer_rrs)?;
    for _ in 0..rr_count {
        let (owner, after_name) = decode_name(packet, offset)?;
        let header = packet
            .get(after_name..after_name + 10)
            .ok_or(DnsWireError::Truncated)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rclass = u16::from_be_bytes([header[2], header[3]]);
        let ttl = parse_rr_ttl([header[4], header[5], header[6], header[7]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));

        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsWireError::InvalidRecord)?;
        let rdata = packet
            .get(rdata_start..rdata_end)
            .ok_or(DnsWireError::Truncated)?;

        if rclass == DNS_CLASS_IN {
            if rtype == DNS_TYPE_CNAME {
                let (target, next) = decode_name(packet, rdata_start)?;
                if next != rdata_end {
                    return Err(DnsWireError::InvalidRecord);
                }
                cnames.push((owner, target, ttl));
            } else if rtype == (expected_qtype as u16) {
                let ip = parse_rdata_ip(expected_qtype, rdata)?;
                records.push((owner, ip, ttl));
            }
        }

        offset = rdata_end;
    }

    let (canonical, min_ttl) =
        resolve_cname_chain_bounded(expected_name, &cnames, MAX_CNAME_DEPTH)?;
    let (addresses, mut min_ttl) =
        collect_canonical_answers_bounded(&canonical, &records, max_extracted_answers, min_ttl)?;
    if addresses.is_empty() {
        let soa_ttl = extract_soa_negative_ttl(packet, offset, nscount, canonical.as_bytes());
        min_ttl = combine_negative_ttl(min_ttl, soa_ttl);
    }

    Ok(DnsResponse {
        id,
        rcode,
        truncated: false,
        addresses,
        min_ttl,
    })
}

/// Extract RFC 2308 §3/§5 negative-cache TTL for an `NXDOMAIN` response.
///
/// Follows the Answer-section `IN CNAME` chain from `expected_name` to the
/// final negated target name, then validates that the Authority-section `SOA`
/// owner is that target name or a DNS ancestor zone on a label boundary.
fn extract_nxdomain_negative_ttl(
    packet: &[u8],
    answer_start: usize,
    ancount: u16,
    nscount: u16,
    expected_name: &str,
) -> Option<u32> {
    let answer_count = usize::from(ancount);
    if answer_count > MAX_ANSWER_RRS || usize::from(nscount) > MAX_AUTHORITY_RRS || nscount == 0 {
        return None;
    }

    let mut offset = answer_start;
    let mut cnames: Vec<(String, String, u32)> = Vec::new();
    for _ in 0..answer_count {
        let (owner, after_name) = decode_name(packet, offset).ok()?;
        let header_end = after_name.checked_add(10)?;
        let header = packet.get(after_name..header_end)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rclass = u16::from_be_bytes([header[2], header[3]]);
        let rr_ttl = parse_rr_ttl([header[4], header[5], header[6], header[7]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let rdata_start = header_end;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }
        if rclass == DNS_CLASS_IN && rtype == DNS_TYPE_CNAME {
            let (target, next) = decode_name(packet, rdata_start).ok()?;
            if next != rdata_end {
                return None;
            }
            cnames.push((owner, target, rr_ttl));
        }
        offset = rdata_end;
    }

    let (canonical, cname_min_ttl) =
        resolve_cname_chain_bounded(expected_name.to_owned(), &cnames, MAX_CNAME_DEPTH).ok()?;
    let soa_ttl = extract_soa_negative_ttl(packet, offset, nscount, canonical.as_bytes());
    combine_negative_ttl(cname_min_ttl, soa_ttl)
}

/// Extract RFC 2308 §3/§5 negative-cache TTL (`min(SOA RR TTL, SOA MINIMUM)`)
/// from the Authority section for `target_name` without turning an otherwise
/// valid response into an error.
fn extract_soa_negative_ttl(
    packet: &[u8],
    start: usize,
    nscount: u16,
    target_name: &[u8],
) -> Option<u32> {
    let mut scratch = [0u8; MAX_DNS_NAME_LEN];
    extract_soa_negative_ttl_with_scratch(
        packet,
        start,
        nscount,
        target_name,
        MAX_COMPRESSION_JUMPS,
        &mut scratch,
    )
}

fn extract_soa_negative_ttl_with_scratch(
    packet: &[u8],
    start: usize,
    nscount: u16,
    target_name: &[u8],
    max_jumps: usize,
    scratch: &mut [u8],
) -> Option<u32> {
    let authority_count = usize::from(nscount);
    if authority_count == 0 || authority_count > MAX_AUTHORITY_RRS {
        return None;
    }

    let mut offset = start;
    let mut soa_negative_ttl: Option<u32> = None;
    for _ in 0..authority_count {
        let (owner_len, after_name) = decode_name_into(packet, offset, max_jumps, scratch).ok()?;
        let header_end = after_name.checked_add(10)?;
        let header = packet.get(after_name..header_end)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rclass = u16::from_be_bytes([header[2], header[3]]);
        let rr_ttl = parse_rr_ttl([header[4], header[5], header[6], header[7]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));

        let rdata_start = header_end;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > packet.len() {
            return None;
        }

        if rclass == DNS_CLASS_IN && rtype == DNS_TYPE_SOA {
            // Check zone ancestry before `mname`/`rname` decoding overwrites `scratch`.
            let owner_matches = is_dns_zone_ancestor_of(&scratch[..owner_len], target_name);
            let (_, after_mname) =
                decode_name_into(packet, rdata_start, max_jumps, scratch).ok()?;
            if after_mname > rdata_end {
                return None;
            }
            let (_, after_rname) =
                decode_name_into(packet, after_mname, max_jumps, scratch).ok()?;
            if after_rname.checked_add(20) != Some(rdata_end) {
                return None;
            }
            let min_bytes = packet.get(after_rname + 16..rdata_end)?;
            if owner_matches {
                let minimum =
                    parse_rr_ttl([min_bytes[0], min_bytes[1], min_bytes[2], min_bytes[3]]);
                let effective = rr_ttl.min(minimum);
                soa_negative_ttl =
                    Some(soa_negative_ttl.map_or(effective, |existing| existing.min(effective)));
            }
        }

        offset = rdata_end;
    }

    soa_negative_ttl
}

fn collect_canonical_answers_bounded<T: PartialEq, A: Copy>(
    canonical: &T,
    records: &[(T, A, u32)],
    max_extracted_answers: usize,
    mut min_ttl: Option<u32>,
) -> Result<(Vec<A>, Option<u32>), DnsWireError> {
    let mut addresses = Vec::new();
    for (owner, ip, ttl) in records {
        if owner == canonical {
            if addresses.len() >= max_extracted_answers {
                return Err(DnsWireError::TooManyRecords);
            }
            min_ttl = Some(min_ttl.map_or(*ttl, |existing| existing.min(*ttl)));
            addresses.push(*ip);
        }
    }
    Ok((addresses, min_ttl))
}

fn resolve_cname_chain_bounded<T: PartialEq + Clone>(
    start: T,
    cnames: &[(T, T, u32)],
    max_depth: usize,
) -> Result<(T, Option<u32>), DnsWireError> {
    let mut min_ttl: Option<u32> = None;
    let mut canonical = start;
    let mut visited: Vec<T> = Vec::new();

    while let Some((_, target, ttl)) = cnames.iter().find(|(owner, _, _)| *owner == canonical) {
        if visited.len() >= max_depth
            || target == &canonical
            || visited.iter().any(|seen| seen == target)
        {
            return Err(DnsWireError::CnameLoop);
        }
        min_ttl = Some(min_ttl.map_or(*ttl, |existing| existing.min(*ttl)));
        visited.push(canonical);
        canonical = target.clone();
    }

    Ok((canonical, min_ttl))
}

#[inline]
fn check_answer_rr_count(ancount: u16, max_answer_rrs: usize) -> Result<usize, DnsWireError> {
    let count = usize::from(ancount);
    if count > max_answer_rrs {
        return Err(DnsWireError::TooManyRecords);
    }
    Ok(count)
}

#[inline]
fn parse_rdata_ip(qtype: RecordType, rdata: &[u8]) -> Result<IpAddr, DnsWireError> {
    match qtype {
        RecordType::A => {
            let octets: [u8; 4] = rdata.try_into().map_err(|_| DnsWireError::InvalidRecord)?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        RecordType::Aaaa => {
            let octets: [u8; 16] = rdata.try_into().map_err(|_| DnsWireError::InvalidRecord)?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
    }
}

fn decode_question(packet: &[u8], start: usize) -> Result<(String, u16, u16, usize), DnsWireError> {
    let mut buf = [0u8; MAX_DNS_NAME_LEN];
    let (len, qtype, qclass, next) = decode_question_into(packet, start, &mut buf)?;
    let name =
        String::from_utf8(buf[..len].to_vec()).expect("validated DNS name bytes are ASCII UTF-8");
    Ok((name, qtype, qclass, next))
}

fn decode_question_into(
    packet: &[u8],
    start: usize,
    out: &mut [u8],
) -> Result<(usize, u16, u16, usize), DnsWireError> {
    let (name_len, after_name) = decode_name_into(packet, start, MAX_COMPRESSION_JUMPS, out)?;
    let tail = packet
        .get(after_name..after_name + 4)
        .ok_or(DnsWireError::Truncated)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Ok((name_len, qtype, qclass, after_name + 4))
}

fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    let mut buf = [0u8; MAX_DNS_NAME_LEN];
    let (len, next) = decode_name_into(packet, start, MAX_COMPRESSION_JUMPS, &mut buf)?;
    Ok((
        String::from_utf8(buf[..len].to_vec()).expect("validated DNS name bytes are ASCII UTF-8"),
        next,
    ))
}

fn decode_name_into(
    packet: &[u8],
    start: usize,
    max_jumps: usize,
    out: &mut [u8],
) -> Result<(usize, usize), DnsWireError> {
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut written = 0usize;

    loop {
        let len_byte = *packet.get(pos).ok_or(DnsWireError::Truncated)?;
        match len_byte & 0xC0 {
            0x00 => {
                if len_byte == 0 {
                    wire_len = wire_len.checked_add(1).ok_or(DnsWireError::InvalidLabel)?;
                    if wire_len > MAX_DNS_NAME_LEN {
                        return Err(DnsWireError::InvalidLabel);
                    }
                    return Ok((written, end_offset.unwrap_or(pos + 1)));
                }

                let label_len = usize::from(len_byte);
                wire_len = wire_len
                    .checked_add(1 + label_len)
                    .ok_or(DnsWireError::InvalidLabel)?;
                // Reserve one byte for the root terminator.
                if wire_len >= MAX_DNS_NAME_LEN {
                    return Err(DnsWireError::InvalidLabel);
                }
                let label = packet
                    .get(pos + 1..pos + 1 + label_len)
                    .ok_or(DnsWireError::Truncated)?;
                if written > 0 {
                    if written >= out.len() {
                        return Err(DnsWireError::InvalidLabel);
                    }
                    out[written] = b'.';
                    written += 1;
                }
                if written + label_len > out.len() {
                    return Err(DnsWireError::InvalidLabel);
                }
                for &byte in label {
                    if !byte.is_ascii_graphic() || byte == b'.' {
                        return Err(DnsWireError::InvalidLabel);
                    }
                    out[written] = byte.to_ascii_lowercase();
                    written += 1;
                }
                pos += 1 + label_len;
            }
            0xC0 => {
                let second = *packet.get(pos + 1).ok_or(DnsWireError::Truncated)?;
                let pointer = usize::from(u16::from_be_bytes([len_byte & 0x3F, second]));
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > max_jumps {
                    return Err(DnsWireError::CompressionLoop);
                }
                if pointer < DNS_HEADER_LEN || pointer >= packet.len() {
                    return Err(DnsWireError::InvalidLabel);
                }
                pos = pointer;
            }
            _ => return Err(DnsWireError::InvalidLabel),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_plain_name(name: &str, out: &mut Vec<u8>) {
        if !name.is_empty() {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
    }

    fn build_response(
        id: u16,
        flags: u16,
        question: Option<(&str, RecordType, u16)>,
        answers: &[(&str, u16, u16, u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&u16::from(question.is_some()).to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());

        if let Some((qname, qtype, qclass)) = question {
            encode_plain_name(qname, &mut out);
            out.extend_from_slice(&(qtype as u16).to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }

        for (owner, rtype, rclass, ttl, rdata) in answers {
            encode_plain_name(owner, &mut out);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&rclass.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[test]
    fn encodes_and_decodes_a_and_aaaa_queries() {
        let mut query_a = Vec::new();
        encode_query(0x1234, "Example.TEST.", RecordType::A, &mut query_a).unwrap();
        assert_eq!(&query_a[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&query_a[4..12], &[0, 1, 0, 0, 0, 0, 0, 1]);

        let response_a = build_response(
            0x1234,
            0x8180,
            Some(("example.test", RecordType::A, DNS_CLASS_IN)),
            &[("EXAMPLE.TEST", 1, DNS_CLASS_IN, 60, &[192, 0, 2, 10])],
        );
        let decoded = decode_response(&response_a, 0x1234, "example.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NoError);
        assert!(!decoded.truncated);
        assert_eq!(
            decoded.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
        );
        assert_eq!(decoded.min_ttl, Some(60));

        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mut query_aaaa = Vec::new();
        encode_query(0, "v6.example.test", RecordType::Aaaa, &mut query_aaaa).unwrap();
        let response_aaaa = build_response(
            0,
            0x8180,
            Some(("v6.example.test", RecordType::Aaaa, DNS_CLASS_IN)),
            &[("v6.example.test", 28, DNS_CLASS_IN, 120, &v6.octets())],
        );
        let decoded =
            decode_response(&response_aaaa, 0, "v6.example.test", RecordType::Aaaa).unwrap();
        assert_eq!(decoded.addresses, vec![IpAddr::V6(v6)]);
        assert_eq!(decoded.min_ttl, Some(120));
    }

    #[test]
    fn follows_compressed_and_out_of_order_cname_chains() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0xABCD_u16.to_be_bytes());
        packet.extend_from_slice(&0x8180_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&3_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());

        // Question at offset 12: alias.example.test
        let qname_offset = packet.len() as u16;
        encode_plain_name("alias.example.test", &mut packet);
        packet.extend_from_slice(&(RecordType::A as u16).to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        // Answer 1 (out of order): final.example.test -> 198.51.100.7
        let final_offset = packet.len() as u16;
        encode_plain_name("final.example.test", &mut packet);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&30_u32.to_be_bytes());
        packet.extend_from_slice(&4_u16.to_be_bytes());
        packet.extend_from_slice(&[198, 51, 100, 7]);

        // Answer 2: mid.example.test -> pointer to final.example.test
        let mid_offset = packet.len() as u16;
        encode_plain_name("mid.example.test", &mut packet);
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&45_u32.to_be_bytes());
        packet.extend_from_slice(&2_u16.to_be_bytes());
        packet.extend_from_slice(&(0xC000 | final_offset).to_be_bytes());

        // Answer 3: pointer to alias.example.test -> pointer to mid.example.test
        packet.extend_from_slice(&(0xC000 | qname_offset).to_be_bytes());
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&20_u32.to_be_bytes());
        packet.extend_from_slice(&2_u16.to_be_bytes());
        packet.extend_from_slice(&(0xC000 | mid_offset).to_be_bytes());

        let decoded =
            decode_response(&packet, 0xABCD, "alias.example.test", RecordType::A).unwrap();
        assert_eq!(
            decoded.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]
        );
        assert_eq!(decoded.min_ttl, Some(20));
    }

    #[test]
    fn rejects_compression_loops_and_cname_cycles() {
        // Compression pointer pointing to itself in answer owner.
        let mut loop_pkt = build_response(
            0x0042,
            0x8180,
            Some(("loop.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        // Set ANCOUNT = 1 and append self-referential pointer.
        loop_pkt[7] = 1;
        let ptr_pos = loop_pkt.len() as u16;
        loop_pkt.extend_from_slice(&(0xC000 | ptr_pos).to_be_bytes());
        loop_pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            decode_response(&loop_pkt, 0x0042, "loop.test", RecordType::A),
            Err(DnsWireError::CompressionLoop)
        );

        let mut cname_a = Vec::new();
        encode_plain_name("b.test", &mut cname_a);
        let mut cname_b = Vec::new();
        encode_plain_name("a.test", &mut cname_b);
        let cycle_pkt = build_response(
            0x0043,
            0x8180,
            Some(("a.test", RecordType::A, DNS_CLASS_IN)),
            &[
                ("a.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 10, &cname_a),
                ("b.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 10, &cname_b),
            ],
        );
        assert_eq!(
            decode_response(&cycle_pkt, 0x0043, "a.test", RecordType::A),
            Err(DnsWireError::CnameLoop)
        );
    }

    #[test]
    fn handles_tc_bit_errors_and_validation_failures() {
        let tc = build_response(
            0x0001,
            0x8380,
            Some(("big.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        let decoded = decode_response(&tc, 0x0001, "big.test", RecordType::A).unwrap();
        assert!(decoded.truncated);
        assert!(decoded.addresses.is_empty());

        let nx = build_response(
            0x0002,
            0x8183,
            Some(("missing.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        let decoded = decode_response(&nx, 0x0002, "missing.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NxDomain);
        assert!(decoded.addresses.is_empty());

        assert_eq!(
            decode_response(&nx, 0x9999, "missing.test", RecordType::A),
            Err(DnsWireError::IdMismatch)
        );
        assert_eq!(
            decode_response(&nx, 0x0002, "other.test", RecordType::A),
            Err(DnsWireError::QuestionMismatch)
        );

        let not_resp = build_response(
            0x0002,
            0x0100,
            Some(("missing.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        assert_eq!(
            decode_response(&not_resp, 0x0002, "missing.test", RecordType::A),
            Err(DnsWireError::NotAResponse)
        );

        assert_eq!(normalize_dns_name(""), Err(DnsWireError::InvalidName));
        assert_eq!(normalize_dns_name("."), Err(DnsWireError::InvalidName));
        assert_eq!(
            normalize_dns_name("bad..example"),
            Err(DnsWireError::InvalidName)
        );
        assert_eq!(
            normalize_dns_name(&"a".repeat(64)),
            Err(DnsWireError::InvalidName)
        );
    }

    #[test]
    fn rejects_answer_snapshot_exceeding_address_or_rr_limits() {
        let mut answers_64 = Vec::with_capacity(MAX_EXTRACTED_ANSWERS);
        for idx in 1..=MAX_EXTRACTED_ANSWERS {
            answers_64.push((
                "many.test",
                1u16,
                DNS_CLASS_IN,
                60u32,
                vec![198, 51, 100, idx as u8],
            ));
        }
        let borrowed_64: Vec<(&str, u16, u16, u32, &[u8])> = answers_64
            .iter()
            .map(|(o, t, c, ttl, d)| (*o, *t, *c, *ttl, d.as_slice()))
            .collect();
        let pkt_64 = build_response(
            0x1111,
            0x8180,
            Some(("many.test", RecordType::A, DNS_CLASS_IN)),
            &borrowed_64,
        );
        let ok_64 = decode_response(&pkt_64, 0x1111, "many.test", RecordType::A).unwrap();
        assert_eq!(ok_64.addresses.len(), MAX_EXTRACTED_ANSWERS);
        assert!(!ok_64.truncated);

        let mut answers_65 = answers_64;
        answers_65.push(("many.test", 1u16, DNS_CLASS_IN, 60u32, vec![10, 0, 0, 1]));
        let borrowed_65: Vec<(&str, u16, u16, u32, &[u8])> = answers_65
            .iter()
            .map(|(o, t, c, ttl, d)| (*o, *t, *c, *ttl, d.as_slice()))
            .collect();
        let pkt_65 = build_response(
            0x1111,
            0x8180,
            Some(("many.test", RecordType::A, DNS_CLASS_IN)),
            &borrowed_65,
        );
        assert_eq!(
            decode_response(&pkt_65, 0x1111, "many.test", RecordType::A),
            Err(DnsWireError::TooManyRecords)
        );

        let mut header_too_many = build_response(
            0x1112,
            0x8180,
            Some(("many.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        header_too_many[6..8].copy_from_slice(&((MAX_ANSWER_RRS as u16) + 1).to_be_bytes());
        assert_eq!(
            decode_response(&header_too_many, 0x1112, "many.test", RecordType::A),
            Err(DnsWireError::TooManyRecords)
        );
    }

    fn build_soa_rdata(mname: &str, rname: &str, minimum: u32) -> Vec<u8> {
        let mut rdata = Vec::new();
        encode_plain_name(mname, &mut rdata);
        encode_plain_name(rname, &mut rdata);
        // SERIAL, REFRESH, RETRY, EXPIRE
        for value in [1u32, 3600, 600, 86400] {
            rdata.extend_from_slice(&value.to_be_bytes());
        }
        rdata.extend_from_slice(&minimum.to_be_bytes());
        rdata
    }

    fn build_response_with_authority(
        id: u16,
        flags: u16,
        question: (&str, RecordType),
        answers: &[(&str, u16, u16, u32, &[u8])],
        authority: &[(&str, u16, u16, u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = build_response(
            id,
            flags,
            Some((question.0, question.1, DNS_CLASS_IN)),
            answers,
        );
        out[8..10].copy_from_slice(&(authority.len() as u16).to_be_bytes());
        for (owner, rtype, rclass, ttl, rdata) in authority {
            encode_plain_name(owner, &mut out);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&rclass.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[test]
    fn extracts_rfc2308_soa_negative_ttl_for_nxdomain_and_nodata() {
        // rr_ttl < minimum
        let soa_hi_min = build_soa_rdata("ns1.test", "admin.test", 600);
        let nx_rr_min = build_response_with_authority(
            0x2001,
            0x8183,
            ("missing.test", RecordType::A),
            &[],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 45, &soa_hi_min)],
        );
        let decoded = decode_response(&nx_rr_min, 0x2001, "missing.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NxDomain);
        assert_eq!(decoded.min_ttl, Some(45));

        // minimum < rr_ttl
        let soa_lo_min = build_soa_rdata("ns1.test", "admin.test", 12);
        let nx_soa_min = build_response_with_authority(
            0x2002,
            0x8183,
            ("missing.test", RecordType::A),
            &[],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 180, &soa_lo_min)],
        );
        assert_eq!(
            decode_response(&nx_soa_min, 0x2002, "missing.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(12)
        );

        // minimum == 0 stays explicitly zero so cache respects zero negative TTL.
        let soa_zero = build_soa_rdata("ns1.test", "admin.test", 0);
        let nx_zero = build_response_with_authority(
            0x2003,
            0x8183,
            ("missing.test", RecordType::A),
            &[],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 180, &soa_zero)],
        );
        assert_eq!(
            decode_response(&nx_zero, 0x2003, "missing.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(0)
        );

        // NXDOMAIN preceded by a CNAME in the Answer section still extracts SOA TTL.
        let mut cname_target = Vec::new();
        encode_plain_name("dead.test", &mut cname_target);
        let nx_with_cname = build_response_with_authority(
            0x2004,
            0x8183,
            ("alias.test", RecordType::A),
            &[(
                "alias.test",
                DNS_TYPE_CNAME,
                DNS_CLASS_IN,
                90,
                &cname_target,
            )],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 33, &soa_hi_min)],
        );
        assert_eq!(
            decode_response(&nx_with_cname, 0x2004, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(33)
        );

        // No authority records -> min_ttl is None.
        let nx_empty = build_response(
            0x2005,
            0x8183,
            Some(("missing.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        assert_eq!(
            decode_response(&nx_empty, 0x2005, "missing.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        // Malformed authority SOA never fails the NXDOMAIN response; returns min_ttl: None.
        let nx_bad_soa = build_response_with_authority(
            0x2006,
            0x8183,
            ("missing.test", RecordType::A),
            &[],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 60, &[0, 0, 1, 2, 3])],
        );
        let bad = decode_response(&nx_bad_soa, 0x2006, "missing.test", RecordType::A).unwrap();
        assert_eq!(bad.rcode, ResponseCode::NxDomain);
        assert_eq!(bad.min_ttl, None);

        // NoError NODATA combines CNAME TTL and SOA TTL using minimum.
        let nodata_soa_only = build_response_with_authority(
            0x2007,
            0x8180,
            ("v6only.test", RecordType::A),
            &[],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 50, &soa_lo_min)],
        );
        let decoded =
            decode_response(&nodata_soa_only, 0x2007, "v6only.test", RecordType::A).unwrap();
        assert!(decoded.addresses.is_empty());
        assert_eq!(decoded.min_ttl, Some(12));

        let nodata_cname_and_soa = build_response_with_authority(
            0x2008,
            0x8180,
            ("alias.test", RecordType::A),
            &[("alias.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 7, &cname_target)],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 50, &soa_lo_min)],
        );
        let decoded =
            decode_response(&nodata_cname_and_soa, 0x2008, "alias.test", RecordType::A).unwrap();
        assert!(decoded.addresses.is_empty());
        assert_eq!(decoded.min_ttl, Some(7));

        // NXDOMAIN folds Answer-section IN CNAME TTLs with Authority SOA negative TTL.
        let nx_cname_5 = build_response_with_authority(
            0x2009,
            0x8183,
            ("alias.test", RecordType::A),
            &[("alias.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 5, &cname_target)],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 33, &soa_hi_min)],
        );
        assert_eq!(
            decode_response(&nx_cname_5, 0x2009, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(5)
        );

        let nx_cname_0 = build_response_with_authority(
            0x200a,
            0x8183,
            ("alias.test", RecordType::A),
            &[("alias.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 0, &cname_target)],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 33, &soa_hi_min)],
        );
        assert_eq!(
            decode_response(&nx_cname_0, 0x200a, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(0)
        );

        // NXDOMAIN CNAME without SOA, or with malformed SOA, must yield None (RFC 2308 §2.2/§5).
        let nx_cname_0_no_soa = build_response(
            0x200b,
            0x8183,
            Some(("alias.test", RecordType::A, DNS_CLASS_IN)),
            &[("alias.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 0, &cname_target)],
        );
        assert_eq!(
            decode_response(&nx_cname_0_no_soa, 0x200b, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        let nx_cname_10_no_soa = build_response(
            0x200c,
            0x8183,
            Some(("alias.test", RecordType::A, DNS_CLASS_IN)),
            &[(
                "alias.test",
                DNS_TYPE_CNAME,
                DNS_CLASS_IN,
                10,
                &cname_target,
            )],
        );
        assert_eq!(
            decode_response(&nx_cname_10_no_soa, 0x200c, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        let nx_cname_10_bad_soa = build_response_with_authority(
            0x200d,
            0x8183,
            ("alias.test", RecordType::A),
            &[(
                "alias.test",
                DNS_TYPE_CNAME,
                DNS_CLASS_IN,
                10,
                &cname_target,
            )],
            &[("test", DNS_TYPE_SOA, DNS_CLASS_IN, 60, &[0, 0, 1, 2, 3])],
        );
        assert_eq!(
            decode_response(&nx_cname_10_bad_soa, 0x200d, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        // Orphan CNAME NODATA and NS referrals without SOA must yield None.
        let nodata_orphan_cname = build_response(
            0x200e,
            0x8180,
            Some(("alias.test", RecordType::A, DNS_CLASS_IN)),
            &[(
                "alias.test",
                DNS_TYPE_CNAME,
                DNS_CLASS_IN,
                10,
                &cname_target,
            )],
        );
        assert_eq!(
            decode_response(&nodata_orphan_cname, 0x200e, "alias.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        let mut ns_target = Vec::new();
        encode_plain_name("ns1.test", &mut ns_target);
        let nodata_referral = build_response_with_authority(
            0x200f,
            0x8180,
            ("sub.test", RecordType::A),
            &[],
            &[("test", 2, DNS_CLASS_IN, 60, &ns_target)],
        );
        assert_eq!(
            decode_response(&nodata_referral, 0x200f, "sub.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        let nx_referral = build_response_with_authority(
            0x2010,
            0x8183,
            ("sub.test", RecordType::A),
            &[],
            &[("test", 2, DNS_CLASS_IN, 60, &ns_target)],
        );
        assert_eq!(
            decode_response(&nx_referral, 0x2010, "sub.test", RecordType::A)
                .unwrap()
                .min_ttl,
            None
        );

        // Valid SOA alongside an NS record still produces the SOA negative TTL.
        let nodata_ns_and_soa = build_response_with_authority(
            0x2011,
            0x8180,
            ("v6only.test", RecordType::A),
            &[],
            &[
                ("test", 2, DNS_CLASS_IN, 60, &ns_target),
                ("test", DNS_TYPE_SOA, DNS_CLASS_IN, 50, &soa_lo_min),
            ],
        );
        assert_eq!(
            decode_response(&nodata_ns_and_soa, 0x2011, "v6only.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(12)
        );
    }

    #[test]
    fn normalizes_rfc2181_high_bit_ttls_before_min_for_all_record_types() {
        assert_eq!(normalize_dns_ttl(0), 0);
        assert_eq!(normalize_dns_ttl(0x7fff_ffff), 0x7fff_ffff);
        assert_eq!(normalize_dns_ttl(0x8000_0000), 0);
        assert_eq!(normalize_dns_ttl(0x8000_0001), 0);
        assert_eq!(normalize_dns_ttl(0xffff_ffff), 0);

        let v4 = [192, 0, 2, 10];
        let v4_b = [192, 0, 2, 11];
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let mut cname_target = Vec::new();
        encode_plain_name("target.test", &mut cname_target);

        for (raw_ttl, expected) in [
            (0_u32, 0_u32),
            (0x7fff_ffff_u32, 0x7fff_ffff_u32),
            (0x8000_0000_u32, 0_u32),
            (0x8000_0001_u32, 0_u32),
            (0xffff_ffff_u32, 0_u32),
        ] {
            let a_pkt = build_response(
                0x3001,
                0x8180,
                Some(("a.test", RecordType::A, DNS_CLASS_IN)),
                &[("a.test", 1, DNS_CLASS_IN, raw_ttl, &v4)],
            );
            assert_eq!(
                decode_response(&a_pkt, 0x3001, "a.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                Some(expected),
                "A ttl={raw_ttl:#x}"
            );

            let aaaa_pkt = build_response(
                0x3002,
                0x8180,
                Some(("v6.test", RecordType::Aaaa, DNS_CLASS_IN)),
                &[("v6.test", 28, DNS_CLASS_IN, raw_ttl, &v6)],
            );
            assert_eq!(
                decode_response(&aaaa_pkt, 0x3002, "v6.test", RecordType::Aaaa)
                    .unwrap()
                    .min_ttl,
                Some(expected),
                "AAAA ttl={raw_ttl:#x}"
            );

            let cname_pkt = build_response(
                0x3003,
                0x8180,
                Some(("alias.test", RecordType::A, DNS_CLASS_IN)),
                &[
                    (
                        "alias.test",
                        DNS_TYPE_CNAME,
                        DNS_CLASS_IN,
                        raw_ttl,
                        &cname_target,
                    ),
                    ("target.test", 1, DNS_CLASS_IN, 60, &v4),
                ],
            );
            assert_eq!(
                decode_response(&cname_pkt, 0x3003, "alias.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                Some(expected.min(60)),
                "CNAME ttl={raw_ttl:#x}"
            );

            let soa_rr_pkt = build_response_with_authority(
                0x3004,
                0x8183,
                ("missing.test", RecordType::A),
                &[],
                &[(
                    "test",
                    DNS_TYPE_SOA,
                    DNS_CLASS_IN,
                    raw_ttl,
                    &build_soa_rdata("ns.test", "adm.test", 60),
                )],
            );
            assert_eq!(
                decode_response(&soa_rr_pkt, 0x3004, "missing.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                Some(expected.min(60)),
                "SOA rr_ttl={raw_ttl:#x}"
            );

            let soa_min_pkt = build_response_with_authority(
                0x3005,
                0x8183,
                ("missing.test", RecordType::A),
                &[],
                &[(
                    "test",
                    DNS_TYPE_SOA,
                    DNS_CLASS_IN,
                    60,
                    &build_soa_rdata("ns.test", "adm.test", raw_ttl),
                )],
            );
            assert_eq!(
                decode_response(&soa_min_pkt, 0x3005, "missing.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                Some(expected.min(60)),
                "SOA min={raw_ttl:#x}"
            );
        }

        // Multiple A records: high-bit TTL must zero the minimum rather than losing to 60.
        let mixed_a = build_response(
            0x3006,
            0x8180,
            Some(("mixed.test", RecordType::A, DNS_CLASS_IN)),
            &[
                ("mixed.test", 1, DNS_CLASS_IN, 60, &v4),
                ("mixed.test", 1, DNS_CLASS_IN, 0x8000_0001, &v4_b),
            ],
        );
        assert_eq!(
            decode_response(&mixed_a, 0x3006, "mixed.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(0)
        );
    }

    #[test]
    fn validates_rfc2308_soa_zone_ancestry_for_nxdomain_nodata_and_cnames() {
        assert!(is_dns_zone_ancestor_of(b"", b"sample.example.test"));
        assert!(is_dns_zone_ancestor_of(
            b"sample.example.test",
            b"sample.example.test"
        ));
        assert!(is_dns_zone_ancestor_of(
            b"example.test",
            b"sample.example.test"
        ));
        assert!(is_dns_zone_ancestor_of(b"test", b"sample.example.test"));
        assert!(!is_dns_zone_ancestor_of(
            b"other.test",
            b"sample.example.test"
        ));
        assert!(!is_dns_zone_ancestor_of(
            b"ample.test",
            b"sample.example.test"
        ));
        assert!(!is_dns_zone_ancestor_of(
            b"example.test",
            b"badexample.test"
        ));
        assert!(!is_dns_zone_ancestor_of(
            b"sub.sample.example.test",
            b"sample.example.test"
        ));

        let soa_rdata = build_soa_rdata("ns1.test", "admin.test", 60);

        // Same zone, parent zone, TLD zone, root zone, and mixed-case owner all match.
        for (flags, zone) in [
            (0x8183, "sample.example.test"),
            (0x8183, "example.test"),
            (0x8183, "EXAMPLE.TEST"),
            (0x8183, "test"),
            (0x8183, ""),
            (0x8180, "sample.example.test"),
            (0x8180, "EXAMPLE.TEST"),
            (0x8180, ""),
        ] {
            let pkt = build_response_with_authority(
                0x4001,
                flags,
                ("sample.example.test", RecordType::A),
                &[],
                &[(zone, DNS_TYPE_SOA, DNS_CLASS_IN, 120, &soa_rdata)],
            );
            assert_eq!(
                decode_response(&pkt, 0x4001, "sample.example.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                Some(60),
                "flags={flags:#x} zone={zone:?}"
            );
        }

        // Unrelated zone, child zone, and pseudo-suffixes yield None on both NXDOMAIN and NODATA.
        for (flags, qname, zone) in [
            (0x8183, "sample.example.test", "other.test"),
            (0x8180, "sample.example.test", "other.test"),
            (0x8183, "sample.example.test", "ample.test"),
            (0x8180, "sample.example.test", "ample.test"),
            (0x8183, "badexample.test", "example.test"),
            (0x8183, "sample.example.test", "sub.sample.example.test"),
        ] {
            let pkt = build_response_with_authority(
                0x4002,
                flags,
                (qname, RecordType::A),
                &[],
                &[(zone, DNS_TYPE_SOA, DNS_CLASS_IN, 120, &soa_rdata)],
            );
            assert_eq!(
                decode_response(&pkt, 0x4002, qname, RecordType::A)
                    .unwrap()
                    .min_ttl,
                None,
                "flags={flags:#x} qname={qname} zone={zone}"
            );
        }

        // Compressed SOA owner pointer pointing into the echoed question matches correctly.
        let mut comp_pkt = build_response_with_authority(
            0x4003,
            0x8183,
            ("sample.example.test", RecordType::A),
            &[],
            &[],
        );
        comp_pkt[8..10].copy_from_slice(&1_u16.to_be_bytes());
        // Question label "sample" is at offset 12, "example" starts at offset 19.
        comp_pkt.extend_from_slice(&(0xC000_u16 | 19).to_be_bytes());
        comp_pkt.extend_from_slice(&DNS_TYPE_SOA.to_be_bytes());
        comp_pkt.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        comp_pkt.extend_from_slice(&120_u32.to_be_bytes());
        comp_pkt.extend_from_slice(&(soa_rdata.len() as u16).to_be_bytes());
        comp_pkt.extend_from_slice(&soa_rdata);
        assert_eq!(
            decode_response(&comp_pkt, 0x4003, "sample.example.test", RecordType::A)
                .unwrap()
                .min_ttl,
            Some(60)
        );

        // Cross-zone CNAME: SOA must match the final target zone, not the original query zone.
        let mut dst_target = Vec::new();
        encode_plain_name("dst.other.test", &mut dst_target);
        let mut mid_target = Vec::new();
        encode_plain_name("mid.example.test", &mut mid_target);
        for flags in [0x8183_u16, 0x8180_u16] {
            // Out-of-order 2-hop CNAME chain: alias.example.test -> mid.example.test -> dst.other.test.
            let bad_zone = build_response_with_authority(
                0x4004,
                flags,
                ("alias.example.test", RecordType::A),
                &[
                    (
                        "mid.example.test",
                        DNS_TYPE_CNAME,
                        DNS_CLASS_IN,
                        45,
                        &dst_target,
                    ),
                    (
                        "alias.example.test",
                        DNS_TYPE_CNAME,
                        DNS_CLASS_IN,
                        90,
                        &mid_target,
                    ),
                ],
                &[("example.test", DNS_TYPE_SOA, DNS_CLASS_IN, 120, &soa_rdata)],
            );
            assert_eq!(
                decode_response(&bad_zone, 0x4004, "alias.example.test", RecordType::A)
                    .unwrap()
                    .min_ttl,
                None,
                "old-zone SOA must be rejected flags={flags:#x}"
            );

            for valid_zone in ["other.test", ""] {
                let good_zone = build_response_with_authority(
                    0x4005,
                    flags,
                    ("alias.example.test", RecordType::A),
                    &[
                        (
                            "mid.example.test",
                            DNS_TYPE_CNAME,
                            DNS_CLASS_IN,
                            45,
                            &dst_target,
                        ),
                        (
                            "alias.example.test",
                            DNS_TYPE_CNAME,
                            DNS_CLASS_IN,
                            90,
                            &mid_target,
                        ),
                    ],
                    &[(valid_zone, DNS_TYPE_SOA, DNS_CLASS_IN, 120, &soa_rdata)],
                );
                assert_eq!(
                    decode_response(&good_zone, 0x4005, "alias.example.test", RecordType::A)
                        .unwrap()
                        .min_ttl,
                    Some(45),
                    "target-zone SOA must cache flags={flags:#x} zone={valid_zone:?}"
                );
            }
        }

        // CNAME cycle on NXDOMAIN still returns an uncached NXDOMAIN rather than failing closed on caching.
        let mut a_target = Vec::new();
        encode_plain_name("a.example.test", &mut a_target);
        let mut b_target = Vec::new();
        encode_plain_name("b.example.test", &mut b_target);
        let nx_cycle = build_response_with_authority(
            0x4006,
            0x8183,
            ("a.example.test", RecordType::A),
            &[
                (
                    "a.example.test",
                    DNS_TYPE_CNAME,
                    DNS_CLASS_IN,
                    60,
                    &b_target,
                ),
                (
                    "b.example.test",
                    DNS_TYPE_CNAME,
                    DNS_CLASS_IN,
                    60,
                    &a_target,
                ),
            ],
            &[("example.test", DNS_TYPE_SOA, DNS_CLASS_IN, 120, &soa_rdata)],
        );
        let decoded = decode_response(&nx_cycle, 0x4006, "a.example.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NxDomain);
        assert_eq!(decoded.min_ttl, None);
    }
}

#[cfg(kani)]
#[kani::proof]
fn production_dns_header_validation() {
    let packet: [u8; DNS_HEADER_LEN] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= DNS_HEADER_LEN);
    let expected_id: u16 = kani::any();

    let result = parse_response_header(&packet[..len], expected_id);
    if len < DNS_HEADER_LEN {
        assert_eq!(result.err(), Some(DnsWireError::Truncated));
        return;
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        assert_eq!(result.err(), Some(DnsWireError::IdMismatch));
        return;
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        assert_eq!(result.err(), Some(DnsWireError::NotAResponse));
        return;
    }

    let truncated = (flags & 0x0200) != 0;
    let rcode_raw = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    if qdcount > 1 || (qdcount == 0 && !truncated) {
        assert_eq!(result.err(), Some(DnsWireError::QuestionMismatch));
    } else {
        let header = result.expect("valid header passes");
        assert_eq!(header.id, expected_id);
        assert_eq!(header.truncated, truncated);
        assert_eq!(header.qdcount, qdcount);
        assert_eq!(header.ancount, ancount);
        assert_eq!(header.rcode, ResponseCode::from_u8(rcode_raw));
        assert_eq!(header.rcode.as_u8(), rcode_raw);
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn production_dns_query_and_answer_roundtrip() {
    let id: u16 = kani::any();
    let ch: u8 = kani::any();
    kani::assume(ch.is_ascii_graphic() && ch != b'.');
    let is_v6: bool = kani::any();
    let qtype = if is_v6 {
        RecordType::Aaaa
    } else {
        RecordType::A
    };

    let mut wire = [0u8; 32];
    let written = encode_query_into(id, &[ch], qtype, &mut wire)
        .expect("single-character graphic host is valid");
    assert_eq!(written, DNS_HEADER_LEN + 3 + 4 + 11);
    assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), id);
    assert_eq!(u16::from_be_bytes([wire[2], wire[3]]), 0x0100);
    assert_eq!(u16::from_be_bytes([wire[4], wire[5]]), 1);
    assert_eq!(u16::from_be_bytes([wire[10], wire[11]]), 1);
    assert_eq!(
        u16::from_be_bytes([wire[DNS_HEADER_LEN + 10], wire[DNS_HEADER_LEN + 11]]),
        EDNS0_UDP_PAYLOAD_SIZE
    );

    let mut name_out = [0u8; 4];
    let (name_len, decoded_qtype, decoded_qclass, q_end) =
        decode_question_into(&wire[..written], DNS_HEADER_LEN, &mut name_out)
            .expect("encoded question decodes");
    assert_eq!(&name_out[..name_len], &[ch.to_ascii_lowercase()]);
    assert_eq!(decoded_qtype, qtype as u16);
    assert_eq!(decoded_qclass, DNS_CLASS_IN);
    assert_eq!(q_end, DNS_HEADER_LEN + 3 + 4);

    let rdata_buf: [u8; 17] = kani::any();
    let rdata_len: usize = kani::any();
    kani::assume(rdata_len <= rdata_buf.len());
    let expected_len = if is_v6 { 16 } else { 4 };
    let parsed_ip = parse_rdata_ip(qtype, &rdata_buf[..rdata_len]);
    if rdata_len != expected_len {
        assert_eq!(parsed_ip, Err(DnsWireError::InvalidRecord));
    } else if is_v6 {
        let octets: [u8; 16] = rdata_buf[..16].try_into().unwrap();
        let Ok(IpAddr::V6(ip)) = parsed_ip else {
            panic!("expected IPv6 record");
        };
        assert_eq!(u128::from(ip), u128::from_be_bytes(octets));
    } else {
        let octets: [u8; 4] = rdata_buf[..4].try_into().unwrap();
        let Ok(IpAddr::V4(ip)) = parsed_ip else {
            panic!("expected IPv4 record");
        };
        assert_eq!(u32::from(ip), u32::from_be_bytes(octets));
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn production_dns_name_pointer_bounds() {
    let tail: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= tail.len());

    let mut packet = [0u8; DNS_HEADER_LEN + 4];
    packet[DNS_HEADER_LEN..DNS_HEADER_LEN + len].copy_from_slice(&tail[..len]);
    let slice = &packet[..DNS_HEADER_LEN + len];
    let mut out = [0u8; 4];

    let result = decode_name_into(slice, DNS_HEADER_LEN, 2, &mut out);
    if len == 0 {
        assert_eq!(result, Err(DnsWireError::Truncated));
        return;
    }

    match tail[0] & 0xC0 {
        0x40 | 0x80 => assert_eq!(result, Err(DnsWireError::InvalidLabel)),
        0xC0 => {
            if len < 2 {
                assert_eq!(result, Err(DnsWireError::Truncated));
            } else {
                let ptr = usize::from(u16::from_be_bytes([tail[0] & 0x3F, tail[1]]));
                if ptr < DNS_HEADER_LEN || ptr >= slice.len() {
                    assert_eq!(result, Err(DnsWireError::InvalidLabel));
                } else if ptr == DNS_HEADER_LEN {
                    assert_eq!(result, Err(DnsWireError::CompressionLoop));
                }
            }
        }
        _ => {}
    }

    if let Ok((name_len, next)) = result {
        assert!(name_len <= out.len());
        assert!(next > DNS_HEADER_LEN && next <= slice.len());
        assert!(!out[..name_len].iter().any(|b| b.is_ascii_uppercase()));
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(8)]
fn production_dns_snapshot_completeness() {
    let ancount: u16 = kani::any();
    let max_rrs: usize = kani::any();
    kani::assume(max_rrs <= MAX_ANSWER_RRS);
    let rr_res = check_answer_rr_count(ancount, max_rrs);
    if usize::from(ancount) > max_rrs {
        assert_eq!(rr_res, Err(DnsWireError::TooManyRecords));
    } else {
        assert_eq!(rr_res, Ok(usize::from(ancount)));
    }

    let len: usize = kani::any();
    kani::assume(len <= 4);
    let mut records = [(0u8, 0u8, 0u32); 4];
    let mut matching = 0usize;
    for i in 0..len {
        let owner: u8 = kani::any();
        let addr: u8 = kani::any();
        let ttl: u32 = kani::any();
        kani::assume(owner < 2);
        if owner == 0 {
            matching += 1;
        }
        records[i] = (owner, addr, ttl);
    }

    let init_ttl = if kani::any() { Some(kani::any()) } else { None };
    let collected = collect_canonical_answers_bounded(&0u8, &records[..len], 2, init_ttl);
    if matching > 2 {
        assert_eq!(collected, Err(DnsWireError::TooManyRecords));
    } else {
        let (addrs, out_ttl) = collected.expect("within extracted limit");
        assert_eq!(addrs.len(), matching);
        if matching == 0 {
            assert_eq!(out_ttl, init_ttl);
        } else {
            assert!(out_ttl.is_some());
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(8)]
fn production_dns_cname_chain_bounds() {
    let start: u8 = kani::any();
    kani::assume(start < 4);
    let len: usize = kani::any();
    kani::assume(len <= 3);

    let mut edges = [(0u8, 0u8, 0u32); 3];
    for i in 0..len {
        let owner: u8 = kani::any();
        let target: u8 = kani::any();
        let ttl: u32 = kani::any();
        kani::assume(owner < 4 && target < 4);
        edges[i] = (owner, target, ttl);
    }

    let result = resolve_cname_chain_bounded(start, &edges[..len], 2);
    if let Ok((canonical, min_ttl)) = result {
        assert!(edges[..len].iter().all(|(owner, _, _)| *owner != canonical));
        assert_eq!(min_ttl.is_some(), canonical != start);
    } else {
        assert_eq!(result, Err(DnsWireError::CnameLoop));
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn production_dns_soa_negative_ttl() {
    let rr_ttl: u32 = kani::any();
    let minimum: u32 = kani::any();
    let rtype: u16 = kani::any();
    let rclass: u16 = kani::any();
    let rdlen: u16 = kani::any();
    let trunc_len: usize = kani::any();
    kani::assume(trunc_len <= 33);

    // Bounded symbolic proof of label-boundary DNS zone ancestry (0..=4 bytes).
    let zbuf: [u8; 4] = kani::any();
    let tbuf: [u8; 4] = kani::any();
    let zlen: usize = kani::any();
    let tlen: usize = kani::any();
    kani::assume(zlen <= 4 && tlen <= 4);
    let zone = &zbuf[..zlen];
    let target = &tbuf[..tlen];
    let is_anc = is_dns_zone_ancestor_of(zone, target);
    if zlen == 0 {
        assert!(is_anc);
    } else if zlen > tlen {
        assert!(!is_anc);
    } else if zlen == tlen {
        assert!(is_anc == (zone == target));
    } else {
        let b = tlen - zlen - 1;
        assert!(is_anc == (target[b] == b'.' && &target[b + 1..] == zone));
    }

    // Minimal valid root SOA authority record at offset DNS_HEADER_LEN:
    // owner = "." (1B), type (2B), class (2B), ttl (4B), rdlen (2B),
    // mname = "." (1B), rname = "." (1B), serial/refresh/retry/expire (16B), minimum (4B).
    let rtype_b = rtype.to_be_bytes();
    let rclass_b = rclass.to_be_bytes();
    let rr_ttl_b = rr_ttl.to_be_bytes();
    let rdlen_b = rdlen.to_be_bytes();
    let min_b = minimum.to_be_bytes();
    let mut packet = [0u8; DNS_HEADER_LEN + 33];
    let p = DNS_HEADER_LEN;
    packet[p + 1] = rtype_b[0];
    packet[p + 2] = rtype_b[1];
    packet[p + 3] = rclass_b[0];
    packet[p + 4] = rclass_b[1];
    packet[p + 5] = rr_ttl_b[0];
    packet[p + 6] = rr_ttl_b[1];
    packet[p + 7] = rr_ttl_b[2];
    packet[p + 8] = rr_ttl_b[3];
    packet[p + 9] = rdlen_b[0];
    packet[p + 10] = rdlen_b[1];
    packet[p + 29] = min_b[0];
    packet[p + 30] = min_b[1];
    packet[p + 31] = min_b[2];
    packet[p + 32] = min_b[3];

    let norm_rr = normalize_dns_ttl(rr_ttl);
    let norm_min = normalize_dns_ttl(minimum);
    assert!(
        norm_rr
            == if (rr_ttl & 0x8000_0000) != 0 {
                0
            } else {
                rr_ttl
            }
    );
    assert!(norm_rr <= 0x7fff_ffff);
    assert!(norm_min <= 0x7fff_ffff);

    let mut scratch = [0u8; 4];
    assert!(
        extract_soa_negative_ttl_with_scratch(
            &packet[..p + trunc_len],
            p,
            0,
            b"x.a",
            2,
            &mut scratch
        )
        .is_none()
    );

    let result = extract_soa_negative_ttl_with_scratch(
        &packet[..p + trunc_len],
        p,
        1,
        b"x.a",
        2,
        &mut scratch,
    );
    let valid_soa =
        trunc_len == 33 && rdlen == 22 && rclass == DNS_CLASS_IN && rtype == DNS_TYPE_SOA;
    if valid_soa {
        assert!(result == Some(norm_rr.min(norm_min)));
    } else {
        assert!(result.is_none());
    }

    // Non-root 1-label SOA (owner = "a." or "b.", 35B):
    // must accept matching ancestor "a" for "x.a", reject unrelated "b", and reject
    // pseudo-suffix match against "xa".
    let owner_ch: u8 = if kani::any() { b'a' } else { b'b' };
    let trunc2: usize = kani::any();
    kani::assume(trunc2 <= 35);
    let mut zone_pkt = [0u8; DNS_HEADER_LEN + 35];
    zone_pkt[p] = 1;
    zone_pkt[p + 1] = owner_ch;
    // zone_pkt[p + 2] = 0 (root terminator)
    zone_pkt[p + 4] = 6; // SOA
    zone_pkt[p + 6] = 1; // IN
    zone_pkt[p + 7] = rr_ttl_b[0];
    zone_pkt[p + 8] = rr_ttl_b[1];
    zone_pkt[p + 9] = rr_ttl_b[2];
    zone_pkt[p + 10] = rr_ttl_b[3];
    zone_pkt[p + 12] = 22;
    zone_pkt[p + 31] = min_b[0];
    zone_pkt[p + 32] = min_b[1];
    zone_pkt[p + 33] = min_b[2];
    zone_pkt[p + 34] = min_b[3];

    let zone_res = extract_soa_negative_ttl_with_scratch(
        &zone_pkt[..p + trunc2],
        p,
        1,
        b"x.a",
        2,
        &mut scratch,
    );
    if trunc2 == 35 && owner_ch == b'a' {
        assert!(zone_res == Some(norm_rr.min(norm_min)));
    } else {
        assert!(zone_res.is_none());
    }
    assert!(
        extract_soa_negative_ttl_with_scratch(
            &zone_pkt[..p + trunc2],
            p,
            1,
            b"xa",
            2,
            &mut scratch
        )
        .is_none()
    );

    let cname_ttl: u32 = kani::any();
    let norm_cname = normalize_dns_ttl(cname_ttl);
    let opt_cname = kani::any::<bool>().then_some(cname_ttl);
    let opt_soa = kani::any::<bool>().then_some(rr_ttl);
    let combined = combine_negative_ttl(opt_cname, opt_soa);
    match opt_soa {
        None => {
            assert!(combined.is_none());
        }
        Some(_) => {
            let expected = match opt_cname {
                Some(_) => norm_cname.min(norm_rr),
                None => norm_rr,
            };
            assert!(combined == Some(expected));
        }
    }
}
