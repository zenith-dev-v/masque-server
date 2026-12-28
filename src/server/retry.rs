//! Opaque, authenticated QUIC Retry tokens.
//!
//! Tokens are intentionally process-local: a fresh key on restart invalidates
//! outstanding tokens, which live for only a few seconds and carry no session
//! state. The client address is bound by IP rather than port so a NAT is free
//! to rewrite its mapping between the Retry packet and the second Initial.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::QuicRetryMode;
use crate::crypto::{
    AES_256_GCM_KEY_LEN, AES_256_GCM_NONCE_LEN, AES_256_GCM_TAG_LEN, Aes256GcmKey, rand_bytes,
};

use masque_wire::retry::{self, MAX_BODY_LEN, MAX_TOKEN_LEN, NONCE_LEN};
const KEY_LEN: usize = AES_256_GCM_KEY_LEN;
const _: () = assert!(
    retry::MAX_CID_LEN == quiche::MAX_CONN_ID_LEN
        && NONCE_LEN == AES_256_GCM_NONCE_LEN
        && retry::TAG_LEN == AES_256_GCM_TAG_LEN
);
const TOKEN_CONTEXT: &[u8] = b"quic retry address validation";

#[derive(Debug)]
pub(super) struct RetryTokenError;

impl From<boring::error::ErrorStack> for RetryTokenError {
    fn from(_: boring::error::ErrorStack) -> Self {
        Self
    }
}

impl From<crate::crypto::AeadError> for RetryTokenError {
    fn from(_: crate::crypto::AeadError) -> Self {
        Self
    }
}

pub(super) struct RetryTokenCodec {
    keys: Mutex<RetryKeys>,
    epoch: Instant,
    ttl: Duration,
}

// NIST SP 800-38D §8.3, RBG-based 96-bit IV construction. Every
// reservation counts, including an invocation that subsequently fails.
const MAX_MINTS_PER_KEY: u64 = 1 << 32;

struct RetryKeys {
    current: Arc<Aes256GcmKey>,
    reservations: u64,
    previous: Option<(Arc<Aes256GcmKey>, u64)>,
}

impl RetryKeys {
    fn reserve(&mut self, now: u64, ttl: u64) -> Result<Arc<Aes256GcmKey>, RetryTokenError> {
        if self.reservations == MAX_MINTS_PER_KEY {
            // Bound retained generations without evicting still-valid tokens.
            if self
                .previous
                .as_ref()
                .is_some_and(|(_, end)| now.saturating_sub(*end) <= ttl)
            {
                return Err(RetryTokenError);
            }
            let mut material = zeroize::Zeroizing::new([0; KEY_LEN]);
            rand_bytes(&mut material[..])?;
            let next = Arc::new(Aes256GcmKey::new(&material)?);
            self.previous = Some((std::mem::replace(&mut self.current, next), now));
            self.reservations = 0;
        }
        self.reservations += 1;
        Ok(Arc::clone(&self.current))
    }
}

impl RetryTokenCodec {
    pub(super) fn new(key: &[u8], ttl: Duration) -> Result<Self, RetryTokenError> {
        let key: &[u8; KEY_LEN] = key.try_into().map_err(|_| RetryTokenError)?;
        Ok(Self {
            keys: Mutex::new(RetryKeys {
                current: Arc::new(Aes256GcmKey::new(key)?),
                reservations: 0,
                previous: None,
            }),
            epoch: Instant::now(),
            ttl,
        })
    }

    pub(super) fn mint(
        &self,
        source: SocketAddr,
        local: SocketAddr,
        original_dcid: &quiche::ConnectionId<'_>,
    ) -> Result<Vec<u8>, RetryTokenError> {
        if !(1..=quiche::MAX_CONN_ID_LEN).contains(&original_dcid.len()) {
            return Err(RetryTokenError);
        }
        let (key, now) = {
            let mut keys = self.keys.lock().expect("Retry keys poisoned");
            let now = self.epoch.elapsed().as_secs();
            (keys.reserve(now, self.ttl.as_secs())?, now)
        };
        let mut nonce = [0; NONCE_LEN];
        rand_bytes(&mut nonce)?;

        let mut body = Vec::with_capacity(MAX_TOKEN_LEN);
        body.extend_from_slice(&nonce);
        retry::append_body(&mut body, now, source, local, original_dcid).ok_or(RetryTokenError)?;
        key.seal_in_place_append_tag(&nonce, TOKEN_CONTEXT, &mut body, NONCE_LEN)?;
        Ok(body)
    }

    pub(super) fn validate(
        &self,
        source: SocketAddr,
        local: SocketAddr,
        token: &[u8],
    ) -> Option<quiche::ConnectionId<'static>> {
        self.validate_at(source, local, token, self.epoch.elapsed().as_secs())
    }

    fn validate_at(
        &self,
        source: SocketAddr,
        local: SocketAddr,
        token: &[u8],
        now: u64,
    ) -> Option<quiche::ConnectionId<'static>> {
        // Bound unauthenticated allocation and decryption before inspecting
        // any fields. No version, timestamp, address, or CID is sent in clear.
        let (nonce, ciphertext) = retry::envelope(token)?;
        let mut storage = [0_u8; MAX_BODY_LEN];
        let (current, previous) = {
            let mut keys = self.keys.lock().expect("Retry keys poisoned");
            if keys
                .previous
                .as_ref()
                .is_some_and(|(_, end)| now.saturating_sub(*end) > self.ttl.as_secs())
            {
                keys.previous = None;
            }
            (
                Arc::clone(&keys.current),
                keys.previous.as_ref().map(|(key, _)| Arc::clone(key)),
            )
        };
        let body = if let Some(body) = current.open(nonce, TOKEN_CONTEXT, ciphertext, &mut storage)
        {
            body
        } else {
            previous?.open(nonce, TOKEN_CONTEXT, ciphertext, &mut storage)?
        };

        retry::validated_cid(body, source, local, now, self.ttl.as_secs())
            .map(|cid| quiche::ConnectionId::from_vec(cid.to_vec()))
    }
}

pub(super) fn retry_required(
    mode: QuicRetryMode,
    active_connections: usize,
    adaptive_threshold: usize,
) -> bool {
    match mode {
        QuicRetryMode::Off => false,
        QuicRetryMode::Always => true,
        QuicRetryMode::Adaptive => active_connections >= adaptive_threshold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec(ttl: Duration) -> RetryTokenCodec {
        RetryTokenCodec::new(&[0x42; 32], ttl).unwrap()
    }

    #[test]
    fn rotation_preserves_live_tokens_and_reserves_before_sealing() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.1:12".parse().unwrap();
        let local = "192.0.2.2:34".parse().unwrap();
        let cid = quiche::ConnectionId::from_ref(b"cid");
        codec.keys.lock().unwrap().reservations = MAX_MINTS_PER_KEY - 1;
        let old = codec.mint(source, local, &cid).unwrap();
        let fresh = codec.mint(source, local, &cid).unwrap();
        for token in [old, fresh] {
            assert_eq!(codec.validate(source, local, &token).unwrap(), cid);
        }
        let mut keys = codec.keys.lock().unwrap();
        assert_eq!(keys.reservations, 1);
        keys.reservations = MAX_MINTS_PER_KEY;
        let end = keys.previous.as_ref().unwrap().1;
        assert!(keys.reserve(end + 30, 30).is_err());
        assert!(keys.reserve(end + 31, 30).is_ok());
        assert_eq!(keys.reservations, 1);
    }

    #[test]
    fn token_round_trips_and_carries_the_original_dcid() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.10:12345".parse().unwrap();
        let local = "[2001:db8::1]:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();
        assert_eq!(codec.validate(source, local, &token).unwrap(), odcid);
    }

    #[test]
    fn token_is_bound_to_source_ip_but_not_source_port() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.10:12345".parse().unwrap();
        let local = "192.0.2.20:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();

        assert!(
            codec
                .validate("192.0.2.10:54321".parse().unwrap(), local, &token)
                .is_some()
        );
        assert!(
            codec
                .validate("192.0.2.11:12345".parse().unwrap(), local, &token)
                .is_none()
        );
    }

    #[test]
    fn token_is_bound_to_listener_and_authenticated() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.10:12345".parse().unwrap();
        let local = "192.0.2.20:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let mut token = codec.mint(source, local, &odcid).unwrap();
        assert!(
            codec
                .validate(source, "192.0.2.20:8443".parse().unwrap(), &token)
                .is_none()
        );
        token[10] ^= 1;
        assert!(codec.validate(source, local, &token).is_none());
    }

    #[test]
    fn token_keeps_a_link_local_listener_scope() {
        let codec = codec(Duration::from_secs(30));
        let source = "[2001:db8::10]:12345".parse().unwrap();
        let local = "[fe80::1%2]:443".parse().unwrap();
        let other_scope = "[fe80::1%3]:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();

        assert!(codec.validate(source, local, &token).is_some());
        assert!(codec.validate(source, other_scope, &token).is_none());
    }

    #[test]
    fn token_expires_after_its_ttl() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.10:12345".parse().unwrap();
        let local = "192.0.2.20:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();

        assert!(codec.validate_at(source, local, &token, 30).is_some());
        assert!(codec.validate_at(source, local, &token, 31).is_none());
    }

    #[test]
    fn tokens_encrypt_bindings_with_fresh_nonces() {
        let codec = codec(Duration::from_secs(30));
        let source = "[2001:db8::1234]:23456".parse().unwrap();
        let local = "[2001:db8::5678]:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"public-cid-sentinel!");
        let mut nonces = std::collections::HashSet::new();
        let mut lengths = std::collections::HashSet::new();
        for _ in 0..64 {
            let token = codec.mint(source, local, &odcid).unwrap();
            assert!((retry::MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token.len()));
            assert!(nonces.insert(token[..NONCE_LEN].to_vec()));
            lengths.insert(token.len());
            assert!(
                !token
                    .windows(odcid.len())
                    .any(|value| value == odcid.as_ref())
            );
            assert_eq!(codec.validate(source, local, &token).unwrap(), odcid);
        }
        assert_eq!(lengths.len(), 1, "token size follows its encoded fields");
    }

    #[test]
    fn token_bounds_cover_address_families_and_cid_lengths() {
        let codec = codec(Duration::from_secs(30));
        let sources = ["192.0.2.10:12345", "[2001:db8::10]:12345"];
        let listeners = ["192.0.2.20:443", "[2001:db8::20]:443"];
        let mut shortest = usize::MAX;
        let mut longest = 0;
        for source in sources {
            for local in listeners {
                for len in 1..=quiche::MAX_CONN_ID_LEN {
                    let source = source.parse().unwrap();
                    let local = local.parse().unwrap();
                    let odcid = quiche::ConnectionId::from_vec(vec![0x42; len]);
                    let token = codec.mint(source, local, &odcid).unwrap();
                    assert_eq!(codec.validate(source, local, &token).unwrap(), odcid);
                    shortest = shortest.min(token.len());
                    longest = longest.max(token.len());
                }
            }
        }
        assert_eq!(shortest, retry::MIN_TOKEN_LEN);
        assert_eq!(longest, MAX_TOKEN_LEN);
    }

    #[test]
    fn tampering_truncation_append_and_wrong_key_are_rejected() {
        let codec = codec(Duration::from_secs(30));
        let source = "192.0.2.10:12345".parse().unwrap();
        let local = "192.0.2.20:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();
        for index in 0..token.len() {
            let mut changed = token.clone();
            changed[index] ^= 1;
            assert!(codec.validate(source, local, &changed).is_none());
            assert!(codec.validate(source, local, &token[..index]).is_none());
        }
        let mut appended = token.clone();
        appended.push(0);
        assert!(codec.validate(source, local, &appended).is_none());
        let other = RetryTokenCodec::new(&[0x24; 32], Duration::from_secs(30)).unwrap();
        assert!(other.validate(source, local, &token).is_none());
        assert!(
            codec
                .validate(source, local, &[0; MAX_TOKEN_LEN + 1])
                .is_none()
        );
        assert!(
            codec
                .mint(source, local, &quiche::ConnectionId::from_ref(b""))
                .is_err()
        );
        assert!(
            codec
                .mint(source, local, &quiche::ConnectionId::from_ref(&[0; 21]))
                .is_err()
        );
    }

    #[test]
    fn encrypted_tokens_keep_ipv4_mapped_address_equivalence() {
        let codec = codec(Duration::from_secs(30));
        let source = "[::ffff:192.0.2.10]:12345".parse().unwrap();
        let local = "[::ffff:192.0.2.20]:443".parse().unwrap();
        let odcid = quiche::ConnectionId::from_ref(b"original-dcid");
        let token = codec.mint(source, local, &odcid).unwrap();
        assert_eq!(
            codec
                .validate(
                    "192.0.2.10:54321".parse().unwrap(),
                    "192.0.2.20:443".parse().unwrap(),
                    &token
                )
                .unwrap(),
            odcid
        );
    }

    #[test]
    fn policy_switches_only_at_the_adaptive_threshold() {
        assert!(!retry_required(QuicRetryMode::Off, 1_000, 64));
        assert!(retry_required(QuicRetryMode::Always, 0, 64));
        assert!(!retry_required(QuicRetryMode::Adaptive, 63, 64));
        assert!(retry_required(QuicRetryMode::Adaptive, 64, 64));
    }

    #[test]
    fn dst_retry_keys_rotation_and_ttl_window_64_seeds() {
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

        let source: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let odcid =
            quiche::ConnectionId::from_ref(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

        for seed in 0u64..64 {
            let mut rng = SplitMix64(seed ^ 0xd194_2e6f_8c53_70b1);
            let ttl_secs = 1 + (rng.next_u64() % 30);
            let codec = codec(Duration::from_secs(ttl_secs));
            let mut now = 0u64;
            let mut tokens: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut prev_end: Option<u64> = None;
            let mut cur_reservations = 0u64;

            for step in 0usize..80 {
                // Mint a token at current key epoch and record its creation timestamp.
                let delta = match rng.next_u64() % 4 {
                    0 => 0,
                    1 => 1,
                    2 => ttl_secs,
                    _ => ttl_secs + 1,
                };
                now = now.saturating_add(delta);

                match rng.next_u64() % 3 {
                    0 => {
                        // Force reservation boundary to test rotation gating under TTL.
                        let mut keys = codec.keys.lock().unwrap();
                        keys.reservations = MAX_MINTS_PER_KEY;
                        let expect_err =
                            prev_end.is_some_and(|end| now.saturating_sub(end) <= ttl_secs);
                        let res = keys.reserve(now, ttl_secs);
                        assert_eq!(res.is_err(), expect_err, "seed={seed} step={step}");
                        if res.is_ok() {
                            prev_end = Some(now);
                            cur_reservations = 1;
                        } else {
                            cur_reservations = MAX_MINTS_PER_KEY;
                        }
                        assert_eq!(keys.reservations, cur_reservations);
                    }
                    _ => {
                        // Mint a real AEAD token with current key if below MAX_MINTS_PER_KEY.
                        let can_mint = cur_reservations < MAX_MINTS_PER_KEY
                            || prev_end.is_none_or(|end| now.saturating_sub(end) > ttl_secs);
                        if can_mint {
                            let (key, prev_was_replaced) = {
                                let mut keys = codec.keys.lock().unwrap();
                                let rotated = keys.reservations == MAX_MINTS_PER_KEY;
                                let k = keys.reserve(now, ttl_secs).unwrap();
                                cur_reservations = keys.reservations;
                                if rotated {
                                    prev_end = Some(now);
                                }
                                (k, rotated)
                            };
                            let mut nonce = [0u8; NONCE_LEN];
                            rand_bytes(&mut nonce).unwrap();
                            let mut body = Vec::with_capacity(MAX_TOKEN_LEN);
                            body.extend_from_slice(&nonce);
                            retry::append_body(&mut body, now, source, local, &odcid).unwrap();
                            key.seal_in_place_append_tag(
                                &nonce,
                                TOKEN_CONTEXT,
                                &mut body,
                                NONCE_LEN,
                            )
                            .unwrap();
                            if prev_was_replaced {
                                tokens.retain(|(created, _)| {
                                    now.saturating_sub(*created) <= ttl_secs
                                });
                            }
                            tokens.push((now, body));
                        }
                    }
                }

                // Every token issued since at most one prior rotation must validate iff within TTL.
                for (created, token) in &tokens {
                    let valid = codec.validate_at(source, local, token, now).is_some();
                    let expected = now.saturating_sub(*created) <= ttl_secs;
                    if !expected {
                        assert!(!valid, "expired token accepted: seed={seed} step={step}");
                    }
                }
            }
        }
    }
}
