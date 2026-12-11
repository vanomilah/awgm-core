use std::any::Any;
use std::io;
use std::sync::Arc;

use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::{Aes128, Aes256};
#[cfg(not(feature = "aws-lc"))]
use aes_gcm::aead::AeadInPlace;
#[cfg(not(feature = "aws-lc"))]
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{Result, bail};
use bytes::BytesMut;
#[cfg(not(feature = "aws-lc"))]
use chacha20poly1305::ChaCha20Poly1305;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, HmacKey, KeyPair, Keys, PacketKey,
    Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ConnectError, ConnectionId, ConnectionIdGenerator, EndpointConfig, Side, TransportError,
    TransportErrorCode,
};
#[cfg(not(feature = "aws-lc"))]
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::pki_types::ServerName;
use rustls::quic::{
    self, ClientConnection, DirectionalKeys, HeaderProtectionKey, KeyChange, Suite,
};
use rustls::{CipherSuite, SupportedCipherSuite};
#[cfg(not(feature = "aws-lc"))]
use rustls::{CipherSuiteCommon, Tls13CipherSuite as RustlsTls13CipherSuite};
use subtle::ConstantTimeEq;

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, tls13_record_nonce};
use crate::utls::{
    Tls13CipherSuite, UtlsClientConfig, UtlsTls13Engine, tls13_hkdf_expand_label,
    tls13_hkdf_extract,
};

const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
// RFC 9369 Section 3.3.3 QUIC v2 Retry Integrity Key & Nonce
const RETRY_INTEGRITY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const RETRY_INTEGRITY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

// RFC 9001 §5.2 & RFC 9369 §3.3.2 QUIC Initial Salts
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const INITIAL_SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Direct single-block RFC 8439 ChaCha20 block function accepting ALL 32-bit block counters
/// `0..=u32::MAX` (including `0xFFFF_FFFF`) without panicking on keystream-limit checks (RFC 9001 §5.4.4).
fn chacha20_block_first5(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 5] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        init[4 + i] =
            u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes([
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ]);
    }
    let mut st = init;
    for _ in 0..10 {
        qr(&mut st, 0, 4, 8, 12);
        qr(&mut st, 1, 5, 9, 13);
        qr(&mut st, 2, 6, 10, 14);
        qr(&mut st, 3, 7, 11, 15);
        qr(&mut st, 0, 5, 10, 15);
        qr(&mut st, 1, 6, 11, 12);
        qr(&mut st, 2, 7, 8, 13);
        qr(&mut st, 3, 4, 9, 14);
    }
    let w0 = st[0].wrapping_add(init[0]).to_le_bytes();
    let w1 = st[1].wrapping_add(init[1]).to_le_bytes();
    [w0[0], w0[1], w0[2], w0[3], w1[0]]
}

#[cfg(not(feature = "aws-lc"))]
mod pure_quic_suites {
    use super::*;

    #[derive(Clone, Copy)]
    pub(super) enum QuicAeadAlg {
        Aes128Gcm,
        Aes256Gcm,
        ChaCha20Poly1305,
    }

    struct PureQuicAlg(QuicAeadAlg);

    pub static QUIC_ALG_AES_128_GCM: &dyn quic::Algorithm = &PureQuicAlg(QuicAeadAlg::Aes128Gcm);
    pub static QUIC_ALG_AES_256_GCM: &dyn quic::Algorithm = &PureQuicAlg(QuicAeadAlg::Aes256Gcm);
    pub static QUIC_ALG_CHACHA20_POLY1305: &dyn quic::Algorithm =
        &PureQuicAlg(QuicAeadAlg::ChaCha20Poly1305);

    impl quic::Algorithm for PureQuicAlg {
        fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
            Box::new(PureRustlsPacketKey::new(self.0, key, iv))
        }

        fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
            Box::new(PureRustlsHpKey::new(self.0, key))
        }

        fn aead_key_len(&self) -> usize {
            match self.0 {
                QuicAeadAlg::Aes128Gcm => 16,
                QuicAeadAlg::Aes256Gcm | QuicAeadAlg::ChaCha20Poly1305 => 32,
            }
        }

        fn fips(&self) -> bool {
            false
        }
    }

    enum HpCipher {
        Aes128(Box<Aes128>),
        Aes256(Box<Aes256>),
        ChaCha20([u8; 32]),
    }

    pub(super) struct PureRustlsHpKey {
        cipher: HpCipher,
    }

    impl PureRustlsHpKey {
        pub(super) fn new(alg: QuicAeadAlg, key: AeadKey) -> Self {
            let cipher = match alg {
                QuicAeadAlg::Aes128Gcm => HpCipher::Aes128(Box::new(
                    Aes128::new_from_slice(&key.as_ref()[..16]).expect("valid aes128 hp key"),
                )),
                QuicAeadAlg::Aes256Gcm => HpCipher::Aes256(Box::new(
                    Aes256::new_from_slice(&key.as_ref()[..32]).expect("valid aes256 hp key"),
                )),
                QuicAeadAlg::ChaCha20Poly1305 => {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&key.as_ref()[..32]);
                    HpCipher::ChaCha20(k)
                }
            };
            Self { cipher }
        }

        fn compute_mask(&self, sample: &[u8]) -> std::result::Result<[u8; 5], rustls::Error> {
            if sample.len() < 16 {
                return Err(rustls::Error::General("QUIC HP sample too short".into()));
            }
            match &self.cipher {
                HpCipher::Aes128(c) => {
                    let mut blk = [0u8; 16];
                    blk.copy_from_slice(&sample[..16]);
                    c.encrypt_block((&mut blk).into());
                    Ok([blk[0], blk[1], blk[2], blk[3], blk[4]])
                }
                HpCipher::Aes256(c) => {
                    let mut blk = [0u8; 16];
                    blk.copy_from_slice(&sample[..16]);
                    c.encrypt_block((&mut blk).into());
                    Ok([blk[0], blk[1], blk[2], blk[3], blk[4]])
                }
                HpCipher::ChaCha20(key) => {
                    let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&sample[4..16]);
                    Ok(chacha20_block_first5(key, counter, &nonce))
                }
            }
        }
    }

    impl HeaderProtectionKey for PureRustlsHpKey {
        fn encrypt_in_place(
            &self,
            sample: &[u8],
            first: &mut u8,
            packet_number: &mut [u8],
        ) -> std::result::Result<(), rustls::Error> {
            let mask = self.compute_mask(sample)?;
            let pn_len = ((*first & 0x03) as usize) + 1;
            if packet_number.len() < pn_len {
                return Err(rustls::Error::General(
                    "QUIC packet_number buffer too short".into(),
                ));
            }
            if *first & 0x80 != 0 {
                *first ^= mask[0] & 0x0f;
            } else {
                *first ^= mask[0] & 0x1f;
            }
            for i in 0..pn_len {
                packet_number[i] ^= mask[1 + i];
            }
            Ok(())
        }

        fn decrypt_in_place(
            &self,
            sample: &[u8],
            first: &mut u8,
            packet_number: &mut [u8],
        ) -> std::result::Result<(), rustls::Error> {
            let mask = self.compute_mask(sample)?;
            if *first & 0x80 != 0 {
                *first ^= mask[0] & 0x0f;
            } else {
                *first ^= mask[0] & 0x1f;
            }
            let pn_len = ((*first & 0x03) as usize) + 1;
            if packet_number.len() < pn_len {
                return Err(rustls::Error::General(
                    "QUIC packet_number buffer too short".into(),
                ));
            }
            for i in 0..pn_len {
                packet_number[i] ^= mask[1 + i];
            }
            Ok(())
        }

        fn sample_len(&self) -> usize {
            16
        }
    }

    enum PacketAead {
        Aes128(Box<Aes128Gcm>),
        Aes256(Box<Aes256Gcm>),
        ChaCha20(Box<ChaCha20Poly1305>),
    }

    struct PureRustlsPacketKey {
        alg: QuicAeadAlg,
        aead: PacketAead,
        iv: Iv,
    }

    impl PureRustlsPacketKey {
        fn new(alg: QuicAeadAlg, key: AeadKey, iv: Iv) -> Self {
            let aead = match alg {
                QuicAeadAlg::Aes128Gcm => PacketAead::Aes128(Box::new(
                    Aes128Gcm::new_from_slice(key.as_ref()).expect("valid aes128 key"),
                )),
                QuicAeadAlg::Aes256Gcm => PacketAead::Aes256(Box::new(
                    Aes256Gcm::new_from_slice(key.as_ref()).expect("valid aes256 key"),
                )),
                QuicAeadAlg::ChaCha20Poly1305 => PacketAead::ChaCha20(Box::new(
                    ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("valid chacha key"),
                )),
            };
            Self { alg, aead, iv }
        }
    }

    impl quic::PacketKey for PureRustlsPacketKey {
        fn encrypt_in_place(
            &self,
            packet_number: u64,
            header: &[u8],
            payload: &mut [u8],
        ) -> std::result::Result<quic::Tag, rustls::Error> {
            let nonce = Nonce::new(&self.iv, packet_number).0;
            let tag_bytes: [u8; 16] = match &self.aead {
                PacketAead::Aes128(c) => c
                    .encrypt_in_place_detached((&nonce).into(), header, payload)
                    .map_err(|_| rustls::Error::EncryptError)?
                    .into(),
                PacketAead::Aes256(c) => c
                    .encrypt_in_place_detached((&nonce).into(), header, payload)
                    .map_err(|_| rustls::Error::EncryptError)?
                    .into(),
                PacketAead::ChaCha20(c) => c
                    .encrypt_in_place_detached((&nonce).into(), header, payload)
                    .map_err(|_| rustls::Error::EncryptError)?
                    .into(),
            };
            Ok(quic::Tag::from(tag_bytes.as_slice()))
        }

        fn decrypt_in_place<'a>(
            &self,
            packet_number: u64,
            header: &[u8],
            payload: &'a mut [u8],
        ) -> std::result::Result<&'a [u8], rustls::Error> {
            if payload.len() < AEAD_TAG_LEN {
                return Err(rustls::Error::DecryptError);
            }
            let plain_len = payload.len() - AEAD_TAG_LEN;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&payload[plain_len..]);
            let nonce = Nonce::new(&self.iv, packet_number).0;
            let ct = &mut payload[..plain_len];
            match &self.aead {
                PacketAead::Aes128(c) => c
                    .decrypt_in_place_detached((&nonce).into(), header, ct, (&tag).into())
                    .map_err(|_| rustls::Error::DecryptError)?,
                PacketAead::Aes256(c) => c
                    .decrypt_in_place_detached((&nonce).into(), header, ct, (&tag).into())
                    .map_err(|_| rustls::Error::DecryptError)?,
                PacketAead::ChaCha20(c) => c
                    .decrypt_in_place_detached((&nonce).into(), header, ct, (&tag).into())
                    .map_err(|_| rustls::Error::DecryptError)?,
            }
            Ok(&payload[..plain_len])
        }

        fn tag_len(&self) -> usize {
            AEAD_TAG_LEN
        }

        fn confidentiality_limit(&self) -> u64 {
            match self.alg {
                QuicAeadAlg::Aes128Gcm | QuicAeadAlg::Aes256Gcm => 1 << 23,
                QuicAeadAlg::ChaCha20Poly1305 => u64::MAX,
            }
        }

        fn integrity_limit(&self) -> u64 {
            match self.alg {
                QuicAeadAlg::Aes128Gcm | QuicAeadAlg::Aes256Gcm => 1 << 52,
                QuicAeadAlg::ChaCha20Poly1305 => 1 << 36,
            }
        }
    }

    fn cipher_suite_rank(cs: SupportedCipherSuite, prefer_chacha20: bool) -> u8 {
        let suite = cs.suite();
        let fallback = if matches!(cs, SupportedCipherSuite::Tls13(_)) {
            3
        } else {
            10
        };
        if prefer_chacha20 {
            match suite {
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 0,
                CipherSuite::TLS13_AES_128_GCM_SHA256 => 1,
                CipherSuite::TLS13_AES_256_GCM_SHA384 => 2,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 4,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 5,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 6,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 7,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 8,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 9,
                _ => fallback,
            }
        } else {
            match suite {
                CipherSuite::TLS13_AES_128_GCM_SHA256 => 0,
                CipherSuite::TLS13_AES_256_GCM_SHA384 => 1,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 2,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 4,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 5,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 6,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 7,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 8,
                CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 9,
                _ => fallback,
            }
        }
    }

    pub(crate) fn order_provider_cipher_suites(
        suites: &mut [SupportedCipherSuite],
        prefer_chacha20: bool,
    ) {
        suites.sort_by_key(|cs| cipher_suite_rank(*cs, prefer_chacha20));
    }

    /// Returns the TLS 1.3 (+ TLS 1.2) cipher suites cloned from `rustls-rustcrypto` with
    /// pure-Rust QUIC header & packet protection enabled, ordered with TLS 1.3 first and
    /// ChaCha20-Poly1305 preferred on targets without hardware AES-GCM.
    pub fn quic_enabled_tls13_suites() -> Vec<SupportedCipherSuite> {
        let base = rustls_rustcrypto::provider();
        let mut out = Vec::new();
        for suite in base.cipher_suites {
            if let SupportedCipherSuite::Tls13(s13) = suite {
                let quic_alg: &'static dyn quic::Algorithm = match s13.common.suite {
                    CipherSuite::TLS13_AES_128_GCM_SHA256 => QUIC_ALG_AES_128_GCM,
                    CipherSuite::TLS13_AES_256_GCM_SHA384 => QUIC_ALG_AES_256_GCM,
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => QUIC_ALG_CHACHA20_POLY1305,
                    _ => continue,
                };
                // Leak the small static Tls13CipherSuite once at startup (3 structs total, <200 bytes)
                // because `SupportedCipherSuite::Tls13` requires `&'static Tls13CipherSuite`.
                let upgraded: &'static RustlsTls13CipherSuite =
                    Box::leak(Box::new(RustlsTls13CipherSuite {
                        common: CipherSuiteCommon {
                            suite: s13.common.suite,
                            hash_provider: s13.common.hash_provider,
                            confidentiality_limit: s13.common.confidentiality_limit,
                        },
                        hkdf_provider: s13.hkdf_provider,
                        aead_alg: s13.aead_alg,
                        quic: Some(quic_alg),
                    }));
                out.push(SupportedCipherSuite::Tls13(upgraded));
            } else {
                out.push(suite);
            }
        }
        order_provider_cipher_suites(&mut out, crate::tls::prefer_chacha20_cipher());
        out
    }
}

#[cfg(not(feature = "aws-lc"))]
pub(crate) use pure_quic_suites::quic_enabled_tls13_suites;

// ---- quinn_proto::crypto::{ClientConfig, Session, HeaderKey, PacketKey} adapter ----

struct QuinnHeaderKey(Box<dyn HeaderProtectionKey>);

impl HeaderKey for QuinnHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_len = self.0.sample_len();
        let Some(split) = pn_offset.checked_add(4) else {
            return;
        };
        if pn_offset == 0 || packet.len() < split.saturating_add(sample_len) {
            return;
        }
        let (header, sample) = packet.split_at_mut(split);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        let _ = self.0.decrypt_in_place(
            &sample[..sample_len],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        );
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_len = self.0.sample_len();
        let Some(split) = pn_offset.checked_add(4) else {
            return;
        };
        if pn_offset == 0 || packet.len() < split.saturating_add(sample_len) {
            return;
        }
        let (header, sample) = packet.split_at_mut(split);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = (pn_offset + 3).min(rest.len());
        let _ = self.0.encrypt_in_place(
            &sample[..sample_len],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        );
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct QuinnPacketKey(Box<dyn quic::PacketKey>);

impl PacketKey for QuinnPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let tag_len = self.0.tag_len();
        let payload_len = rest.len() - tag_len;
        let (payload, tag_out) = rest.split_at_mut(payload_len);
        let tag = self
            .0
            .encrypt_in_place(packet, header, payload)
            .expect("QUIC packet encrypt");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> std::result::Result<(), CryptoError> {
        let plain_len = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

fn convert_keys(k: quic::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(QuinnHeaderKey(k.local.header)),
            remote: Box::new(QuinnHeaderKey(k.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(QuinnPacketKey(k.local.packet)),
            remote: Box::new(QuinnPacketKey(k.remote.packet)),
        },
    }
}

fn convert_directional(k: DirectionalKeys) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    (
        Box::new(QuinnHeaderKey(k.header)),
        Box::new(QuinnPacketKey(k.packet)),
    )
}

fn find_initial_suite(provider: &rustls::crypto::CryptoProvider) -> Result<Suite> {
    for cs in &provider.cipher_suites {
        if let SupportedCipherSuite::Tls13(s13) = cs
            && s13.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256
            && let Some(q) = s13.quic
        {
            return Ok(Suite {
                suite: s13,
                quic: q,
            });
        }
    }
    bail!("active CryptoProvider missing QUIC-enabled TLS13_AES_128_GCM_SHA256")
}

struct PureHmacSha256Key([u8; 64]);

impl HmacKey for PureHmacSha256Key {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("valid hmac key");
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        let n = signature_out.len().min(tag.len());
        signature_out[..n].copy_from_slice(&tag[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> std::result::Result<(), CryptoError> {
        let mut expected = [0u8; 32];
        self.sign(data, &mut expected);
        if signature.len() == 32 && bool::from(expected.ct_eq(signature)) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

const MAX_QUIC_CID_SIZE: usize = 20;

struct FixedLenCidGenerator(usize);

impl ConnectionIdGenerator for FixedLenCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let len = self.0.clamp(1, MAX_QUIC_CID_SIZE);
        let mut buf = [0u8; MAX_QUIC_CID_SIZE];
        let _ = crate::random_bytes(&mut buf[..len]);
        ConnectionId::new(&buf[..len])
    }

    fn cid_len(&self) -> usize {
        self.0.clamp(1, MAX_QUIC_CID_SIZE)
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// Builds a pure-Rust `quinn_proto::EndpointConfig` with a random HMAC-SHA256 stateless reset key
/// (avoids `EndpointConfig::default()` which requires `ring` / `aws-lc-rs`).
pub fn new_pure_endpoint_config() -> Result<EndpointConfig> {
    let mut key = [0u8; 64];
    crate::random_bytes(&mut key)?;
    Ok(EndpointConfig::new(Arc::new(PureHmacSha256Key(key))))
}

/// Builds a pure-Rust `quinn_proto::EndpointConfig` with a fixed local QUIC Connection ID length
/// (e.g. `20` bytes for Cloudflare WARP MASQUE servers that expect 20-byte CIDs).
pub fn new_pure_endpoint_config_with_cid_len(cid_len: usize) -> Result<EndpointConfig> {
    let mut cfg = new_pure_endpoint_config()?;
    let clamped = cid_len.clamp(1, MAX_QUIC_CID_SIZE);
    cfg.cid_generator(move || Box::new(FixedLenCidGenerator(clamped)));
    Ok(cfg)
}

/// `quinn_proto::crypto::ClientConfig` backed by `rustls::quic::ClientConnection`
/// and the active `CryptoProvider` (`aws-lc-rs` hardware/ASM when enabled, pure-Rust otherwise).
pub struct PureQuicClientConfig {
    tls_config: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl PureQuicClientConfig {
    pub fn new(tls_config: Arc<rustls::ClientConfig>) -> Result<Self> {
        let initial = find_initial_suite(tls_config.crypto_provider())?;
        Ok(Self {
            tls_config,
            initial,
        })
    }
}

impl crypto::ClientConfig for PureQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> std::result::Result<Box<dyn Session>, ConnectError> {
        let qver = match version {
            1 => quic::Version::V1,
            0x6b3343cf => quic::Version::V2,
            _ => return Err(ConnectError::UnsupportedVersion),
        };
        let sni = ServerName::try_from(server_name.to_string())
            .map_err(|_| ConnectError::InvalidServerName(server_name.to_string()))?;
        let mut tp_bytes = Vec::new();
        params.write(&mut tp_bytes);

        let conn = ClientConnection::new(Arc::clone(&self.tls_config), qver, sni, tp_bytes)
            .map_err(|_| ConnectError::EndpointStopping)?;
        Ok(Box::new(PureQuicSession {
            conn: quic::Connection::Client(conn),
            version: qver,
            initial: self.initial,
            got_handshake_data: false,
            next_secrets: None,
        }))
    }
}

pub struct QuicHandshakeData {
    pub protocol: Option<Vec<u8>>,
}

struct PureQuicSession {
    conn: quic::Connection,
    version: quic::Version,
    initial: Suite,
    got_handshake_data: bool,
    next_secrets: Option<quic::Secrets>,
}

impl Session for PureQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let rside = match side {
            Side::Client => rustls::Side::Client,
            Side::Server => rustls::Side::Server,
        };
        let keys = quic::Keys::initial(
            self.version,
            self.initial.suite,
            self.initial.quic,
            dst_cid,
            rside,
        );
        convert_keys(keys)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(QuicHandshakeData {
            protocol: self.conn.alpn_protocol().map(|p| p.to_vec()),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.conn
            .peer_certificates()
            .map(|certs| Box::new(certs.to_vec()) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.conn.zero_rtt_keys().map(convert_directional)
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.conn {
            quic::Connection::Client(c) => Some(c.is_early_data_accepted()),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        #[allow(deprecated)]
        self.conn.read_hs(buf).map_err(|e| {
            let code = self
                .conn
                .alert()
                .map(|a| TransportErrorCode::crypto(a.into()))
                .unwrap_or_else(|| TransportErrorCode::crypto(0x50));
            TransportError {
                code,
                frame: None,
                reason: e.to_string(),
            }
        })?;
        if !self.got_handshake_data && self.conn.alpn_protocol().is_some() {
            self.got_handshake_data = true;
            return Ok(true);
        }
        if !self.got_handshake_data && !self.conn.is_handshaking() {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match self.conn.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(Side::Client, &mut io::Cursor::new(buf)) {
                Ok(params) => Ok(Some(params)),
                Err(e) => Err(TransportError {
                    code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                    frame: None,
                    reason: e.to_string(),
                }),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let kc = self.conn.write_hs(buf)?;
        match kc {
            KeyChange::Handshake { keys } => Some(convert_keys(keys)),
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                Some(convert_keys(keys))
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let next = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(QuinnPacketKey(next.local)),
            remote: Box::new(QuinnPacketKey(next.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        if payload.len() < AEAD_TAG_LEN {
            return false;
        }
        let split = payload.len() - AEAD_TAG_LEN;
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + split);
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(&payload[..split]);

        let (retry_key, retry_nonce) = match self.version {
            quic::Version::V2 => (&RETRY_INTEGRITY_KEY_V2, &RETRY_INTEGRITY_NONCE_V2),
            _ => (&RETRY_INTEGRITY_KEY_V1, &RETRY_INTEGRITY_NONCE_V1),
        };
        let cipher = AeadCipher::new_aes128_gcm(retry_key);
        let mut empty = [];
        let Ok(tag) = cipher.seal_in_place_detached(retry_nonce, &pseudo, &mut empty) else {
            return false;
        };
        bool::from(tag.ct_eq(&payload[split..]))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        self.conn
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}

// ---- Native uTLS + ECH + Post-Quantum X25519MLKEM768 QUIC adapter ----

enum UtlsHpCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
    ChaCha20([u8; 32]),
}

struct UtlsQuicHeaderKey {
    cipher: UtlsHpCipher,
}

impl UtlsQuicHeaderKey {
    fn new(suite: Tls13CipherSuite, key: &[u8]) -> Result<Self> {
        let cipher = match suite {
            Tls13CipherSuite::Aes128GcmSha256 => UtlsHpCipher::Aes128(Box::new(
                Aes128::new_from_slice(&key[..16])
                    .map_err(|_| anyhow::anyhow!("bad QUIC AES-128 HP key"))?,
            )),
            Tls13CipherSuite::Aes256GcmSha384 => UtlsHpCipher::Aes256(Box::new(
                Aes256::new_from_slice(&key[..32])
                    .map_err(|_| anyhow::anyhow!("bad QUIC AES-256 HP key"))?,
            )),
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key[..32]);
                UtlsHpCipher::ChaCha20(k)
            }
        };
        Ok(Self { cipher })
    }

    fn mask(&self, sample: &[u8]) -> Option<[u8; 5]> {
        if sample.len() < 16 {
            return None;
        }
        match &self.cipher {
            UtlsHpCipher::Aes128(c) => {
                let mut blk = [0u8; 16];
                blk.copy_from_slice(&sample[..16]);
                c.encrypt_block((&mut blk).into());
                Some([blk[0], blk[1], blk[2], blk[3], blk[4]])
            }
            UtlsHpCipher::Aes256(c) => {
                let mut blk = [0u8; 16];
                blk.copy_from_slice(&sample[..16]);
                c.encrypt_block((&mut blk).into());
                Some([blk[0], blk[1], blk[2], blk[3], blk[4]])
            }
            UtlsHpCipher::ChaCha20(k) => {
                let ctr = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..16]);
                Some(chacha20_block_first5(k, ctr, &nonce))
            }
        }
    }
}

impl HeaderKey for UtlsQuicHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let Some(split) = pn_offset.checked_add(4) else {
            return;
        };
        if pn_offset == 0 || packet.len() < split.saturating_add(16) {
            return;
        }
        let Some(mask) = self.mask(&packet[split..split + 16]) else {
            return;
        };
        if packet[0] & 0x80 != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        if pn_offset + pn_len > packet.len() {
            return;
        }
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let Some(split) = pn_offset.checked_add(4) else {
            return;
        };
        if pn_offset == 0 || packet.len() < split.saturating_add(16) {
            return;
        }
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        if pn_offset + pn_len > packet.len() {
            return;
        }
        let Some(mask) = self.mask(&packet[split..split + 16]) else {
            return;
        };
        if packet[0] & 0x80 != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }

    fn sample_size(&self) -> usize {
        16
    }
}

struct UtlsQuicPacketKey {
    suite: Tls13CipherSuite,
    aead: AeadCipher,
    iv: [u8; AEAD_NONCE_LEN],
}

impl PacketKey for UtlsQuicPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let payload_len = rest.len() - AEAD_TAG_LEN;
        let (payload, tag_out) = rest.split_at_mut(payload_len);
        let nonce = tls13_record_nonce(&self.iv, packet);
        let tag = self
            .aead
            .seal_in_place_detached(&nonce, header, payload)
            .expect("uTLS QUIC packet encrypt");
        tag_out.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> std::result::Result<(), CryptoError> {
        if payload.len() < AEAD_TAG_LEN {
            return Err(CryptoError);
        }
        let plain_len = payload.len() - AEAD_TAG_LEN;
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&payload[plain_len..]);
        let nonce = tls13_record_nonce(&self.iv, packet);
        self.aead
            .open_in_place_detached(&nonce, header, &mut payload[..plain_len], &tag)
            .map_err(|_| CryptoError)?;
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        match self.suite {
            Tls13CipherSuite::Aes128GcmSha256 | Tls13CipherSuite::Aes256GcmSha384 => 1 << 23,
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.suite {
            Tls13CipherSuite::Aes128GcmSha256 | Tls13CipherSuite::Aes256GcmSha384 => 1 << 52,
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => 1 << 36,
        }
    }
}

fn quic_labels(
    version: quic::Version,
) -> (&'static [u8], &'static [u8], &'static [u8], &'static [u8]) {
    match version {
        quic::Version::V2 => (b"quicv2 key", b"quicv2 iv", b"quicv2 hp", b"quicv2 ku"),
        _ => (b"quic key", b"quic iv", b"quic hp", b"quic ku"),
    }
}

fn derive_utls_quic_packet_key(
    version: quic::Version,
    suite: Tls13CipherSuite,
    secret: &[u8],
) -> Result<Box<dyn PacketKey>> {
    let (key_lbl, iv_lbl, _, _) = quic_labels(version);
    let key = tls13_hkdf_expand_label(suite, secret, key_lbl, &[], suite.key_len())?;
    let iv_vec = tls13_hkdf_expand_label(suite, secret, iv_lbl, &[], AEAD_NONCE_LEN)?;
    let mut iv = [0u8; AEAD_NONCE_LEN];
    iv.copy_from_slice(&iv_vec);
    let aead = suite.make_aead(&key)?;
    Ok(Box::new(UtlsQuicPacketKey { suite, aead, iv }))
}

fn derive_utls_quic_keys(
    version: quic::Version,
    suite: Tls13CipherSuite,
    local_secret: &[u8],
    remote_secret: &[u8],
) -> Result<Keys> {
    let (_, _, hp_lbl, _) = quic_labels(version);
    let local_hp_key = tls13_hkdf_expand_label(suite, local_secret, hp_lbl, &[], suite.key_len())?;
    let remote_hp_key =
        tls13_hkdf_expand_label(suite, remote_secret, hp_lbl, &[], suite.key_len())?;
    Ok(Keys {
        header: KeyPair {
            local: Box::new(UtlsQuicHeaderKey::new(suite, &local_hp_key)?),
            remote: Box::new(UtlsQuicHeaderKey::new(suite, &remote_hp_key)?),
        },
        packet: KeyPair {
            local: derive_utls_quic_packet_key(version, suite, local_secret)?,
            remote: derive_utls_quic_packet_key(version, suite, remote_secret)?,
        },
    })
}

/// Native `quinn_proto::crypto::ClientConfig` backed by `UtlsTls13Engine` — brings authentic
/// browser `uTLS` fingerprints, real `ECH` (RFC 9849), Post-Quantum `X25519MLKEM768`, and
/// `AeadCipher` (AWS-LC ARMv8-CE/NEON or pure-Rust) to QUIC/HTTP3 protocols
/// (Hysteria2, TUIC, Naive H3, MASQUE H3) on all Keenetic architectures.
pub struct UtlsQuicClientConfig {
    cfg: UtlsClientConfig,
    /// Captures server-supplied RFC 9849 §6.1.6 `retry_configs` when an ECH handshake is rejected.
    retry_slot: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl UtlsQuicClientConfig {
    pub fn new(cfg: UtlsClientConfig) -> Self {
        Self {
            cfg,
            retry_slot: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Creates a fresh per-attempt config with an isolated `retry_slot` so concurrent dials never
    /// race on captured ECH `retry_configs`.
    pub fn clone_fresh(&self) -> Self {
        Self::new(self.cfg.clone())
    }

    /// Returns a cloned config with `ech_config_list` replaced by server-provided `retry_configs`.
    pub fn with_ech_retry_configs(&self, retry_configs: Vec<u8>) -> Self {
        let mut cfg = self.cfg.clone();
        cfg.ech_config_list = Some(retry_configs);
        Self::new(cfg)
    }

    /// Takes any `retry_configs` captured during an ECH-rejected handshake on this config.
    pub fn take_ech_retry_configs(&self) -> Option<Vec<u8>> {
        self.retry_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

impl crypto::ClientConfig for UtlsQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> std::result::Result<Box<dyn Session>, ConnectError> {
        let qver = match version {
            1 => quic::Version::V1,
            0x6b3343cf => quic::Version::V2,
            _ => return Err(ConnectError::UnsupportedVersion),
        };
        let mut tp_bytes = Vec::new();
        params.write(&mut tp_bytes);
        let mut cfg = self.cfg.clone();
        if cfg.server_name.is_empty() {
            cfg.server_name = server_name.to_string();
        }
        let engine = UtlsTls13Engine::new(cfg, true, Some(tp_bytes))
            .map_err(|_| ConnectError::EndpointStopping)?;
        Ok(Box::new(UtlsQuicSession {
            engine,
            version: qver,
            hs_rx_buf: Vec::with_capacity(4096),
            got_handshake_data: false,
            app_suite: None,
            client_app_secret: Vec::new(),
            server_app_secret: Vec::new(),
            retry_slot: Arc::clone(&self.retry_slot),
        }))
    }
}

struct UtlsQuicSession {
    engine: UtlsTls13Engine,
    version: quic::Version,
    hs_rx_buf: Vec<u8>,
    got_handshake_data: bool,
    app_suite: Option<Tls13CipherSuite>,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    retry_slot: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

fn map_utls_handshake_error(
    e: anyhow::Error,
    retry_slot: &std::sync::Mutex<Option<Vec<u8>>>,
) -> TransportError {
    let msg_s = e.to_string();
    let code = if let Some(ech_err) = e.downcast_ref::<crate::utls::EchRejectedError>() {
        if let Some(rc) = ech_err
            .retry_configs
            .as_ref()
            .filter(|b| crate::ech::select_ech_config(b).is_ok())
        {
            *retry_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(rc.clone());
        }
        TransportErrorCode::crypto(0x79) // ech_required (RFC 9849 §6.1.6)
    } else if msg_s.contains("KeyUpdate") || msg_s.contains("expected ") {
        TransportErrorCode::crypto(0x0a) // unexpected_message
    } else {
        TransportErrorCode::crypto(0x28) // handshake_failure
    };
    TransportError {
        code,
        frame: None,
        reason: msg_s,
    }
}

impl Session for UtlsQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let salt = match self.version {
            quic::Version::V2 => &INITIAL_SALT_V2,
            _ => &INITIAL_SALT_V1,
        };
        let initial_secret = tls13_hkdf_extract(Tls13CipherSuite::Aes128GcmSha256, salt, dst_cid);
        let client_in = tls13_hkdf_expand_label(
            Tls13CipherSuite::Aes128GcmSha256,
            &initial_secret,
            b"client in",
            &[],
            32,
        )
        .expect("QUIC client initial secret");
        let server_in = tls13_hkdf_expand_label(
            Tls13CipherSuite::Aes128GcmSha256,
            &initial_secret,
            b"server in",
            &[],
            32,
        )
        .expect("QUIC server initial secret");
        let (local, remote) = match side {
            Side::Client => (&client_in, &server_in),
            Side::Server => (&server_in, &client_in),
        };
        derive_utls_quic_keys(
            self.version,
            Tls13CipherSuite::Aes128GcmSha256,
            local,
            remote,
        )
        .expect("QUIC initial keys")
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(QuicHandshakeData {
            protocol: self.engine.alpn().map(|p| p.to_vec()),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let certs = self.engine.peer_certificates();
        if certs.is_empty() {
            None
        } else {
            Some(Box::new(certs.to_vec()) as Box<dyn Any>)
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        !self.engine.is_connected()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        const MAX_QUIC_HS_BUF: usize = 256 * 1024;
        // RFC 9001 §4.1.4: reject additional handshake data while an encryption-level key change
        // or queued outbound handshake flight (e.g. CH2 after HRR) has not yet been flushed by Quinn.
        if self.engine.has_pending_handshake_keys()
            || self.engine.has_pending_application_keys()
            || self.engine.has_pending_handshake_out()
        {
            return Err(TransportError {
                code: TransportErrorCode::crypto(0x0a), // unexpected_message
                frame: None,
                reason: "QUIC handshake data received before flushing pending key update or flight"
                    .to_string(),
            });
        }
        if self.hs_rx_buf.len().saturating_add(buf.len()) > MAX_QUIC_HS_BUF {
            return Err(TransportError {
                code: TransportErrorCode::crypto(0x50),
                frame: None,
                reason: "QUIC TLS handshake buffer overflow".to_string(),
            });
        }
        self.hs_rx_buf.extend_from_slice(buf);
        while self.hs_rx_buf.len() >= 4 {
            let msg_len = ((self.hs_rx_buf[1] as usize) << 16)
                | ((self.hs_rx_buf[2] as usize) << 8)
                | (self.hs_rx_buf[3] as usize);
            if 4 + msg_len > MAX_QUIC_HS_BUF {
                return Err(TransportError {
                    code: TransportErrorCode::crypto(0x50),
                    frame: None,
                    reason: "QUIC TLS handshake message too large".to_string(),
                });
            }
            if self.hs_rx_buf.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = self.hs_rx_buf.drain(..4 + msg_len).collect();
            self.engine
                .process_handshake_message(&msg)
                .map_err(|e| map_utls_handshake_error(e, &self.retry_slot))?;
            // RFC 9001 §4.1.4: a CRYPTO frame MUST NOT pack messages across an encryption level
            // or flight boundary (e.g. ServerHello + EE in Initial, or HRR + ServerHello before CH2).
            if self.engine.has_pending_handshake_keys()
                || self.engine.has_pending_application_keys()
                || self.engine.has_pending_handshake_out()
            {
                if !self.hs_rx_buf.is_empty() {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x0a), // unexpected_message
                        frame: None,
                        reason: "QUIC handshake bytes crossed encryption level or flight boundary"
                            .to_string(),
                    });
                }
                break;
            }
        }
        if !self.got_handshake_data
            && (self.engine.alpn().is_some()
                || self.engine.server_quic_transport_params().is_some()
                || self.engine.is_connected())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match self.engine.server_quic_transport_params() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(Side::Client, &mut io::Cursor::new(buf)) {
                Ok(params) => Ok(Some(params)),
                Err(e) => Err(TransportError {
                    code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                    frame: None,
                    reason: e.to_string(),
                }),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        // RFC 9001 §4.1.4: when transitioning Initial -> Handshake, return Handshake keys
        // WITHOUT draining Handshake-level outbound bytes into the Initial `buf`.
        if let Some(hs_keys) = self.engine.take_handshake_keys() {
            return derive_utls_quic_keys(
                self.version,
                hs_keys.suite,
                &hs_keys.client_secret,
                &hs_keys.server_secret,
            )
            .ok();
        }
        let out = self.engine.take_handshake_out();
        if !out.is_empty() {
            buf.extend_from_slice(&out);
        }
        if let Some(app_keys) = self.engine.take_application_keys() {
            self.app_suite = Some(app_keys.suite);
            self.client_app_secret = app_keys.client_secret.clone();
            self.server_app_secret = app_keys.server_secret.clone();
            return derive_utls_quic_keys(
                self.version,
                app_keys.suite,
                &app_keys.client_secret,
                &app_keys.server_secret,
            )
            .ok();
        }
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let suite = self.app_suite?;
        let (_, _, _, ku_lbl) = quic_labels(self.version);
        let next_c = tls13_hkdf_expand_label(
            suite,
            &self.client_app_secret,
            ku_lbl,
            &[],
            suite.hash_len(),
        )
        .ok()?;
        let next_s = tls13_hkdf_expand_label(
            suite,
            &self.server_app_secret,
            ku_lbl,
            &[],
            suite.hash_len(),
        )
        .ok()?;
        let local = derive_utls_quic_packet_key(self.version, suite, &next_c).ok()?;
        let remote = derive_utls_quic_packet_key(self.version, suite, &next_s).ok()?;
        self.client_app_secret = next_c;
        self.server_app_secret = next_s;
        Some(KeyPair { local, remote })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        if payload.len() < AEAD_TAG_LEN {
            return false;
        }
        let split = payload.len() - AEAD_TAG_LEN;
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + split);
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(&payload[..split]);

        let (retry_key, retry_nonce) = match self.version {
            quic::Version::V2 => (&RETRY_INTEGRITY_KEY_V2, &RETRY_INTEGRITY_NONCE_V2),
            _ => (&RETRY_INTEGRITY_KEY_V1, &RETRY_INTEGRITY_NONCE_V1),
        };
        let cipher = AeadCipher::new_aes128_gcm(retry_key);
        let mut empty = [];
        let Ok(tag) = cipher.seal_in_place_detached(retry_nonce, &pseudo, &mut empty) else {
            return false;
        };
        bool::from(tag.ct_eq(&payload[split..]))
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        let Some(suite) = self.app_suite else {
            return Err(ExportKeyingMaterialError);
        };
        let exp_master = self.engine.exporter_master_secret();
        if exp_master.is_empty() {
            return Err(ExportKeyingMaterialError);
        }
        let empty_h = crate::utls::tls13_empty_hash(suite);
        let derived = tls13_hkdf_expand_label(suite, exp_master, label, &empty_h, suite.hash_len())
            .map_err(|_| ExportKeyingMaterialError)?;
        let ctx_hash: Vec<u8> = if suite.is_sha384() {
            use sha2::Digest;
            sha2::Sha384::digest(context).to_vec()
        } else {
            use sha2::Digest;
            sha2::Sha256::digest(context).to_vec()
        };
        let out = tls13_hkdf_expand_label(suite, &derived, b"exporter", &ctx_hash, output.len())
            .map_err(|_| ExportKeyingMaterialError)?;
        output.copy_from_slice(&out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "aws-lc"))]
    #[test]
    fn quic_header_protection_roundtrip_all_algs() {
        use super::pure_quic_suites::{PureRustlsHpKey, QuicAeadAlg};
        use rustls::quic::HeaderProtectionKey;

        let sample = [0x42u8; 16];
        for alg in [
            QuicAeadAlg::Aes128Gcm,
            QuicAeadAlg::Aes256Gcm,
            QuicAeadAlg::ChaCha20Poly1305,
        ] {
            let key = AeadKey::from([0x77u8; 32]);
            let hp = PureRustlsHpKey::new(alg, key);
            let mut first = 0x41u8; // short header, 2-byte pn
            let mut pn = [0x12u8, 0x34, 0x00, 0x00];
            hp.encrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            assert_ne!((first, pn[0], pn[1]), (0x41, 0x12, 0x34));
            hp.decrypt_in_place(&sample, &mut first, &mut pn).unwrap();
            assert_eq!((first, pn[0], pn[1]), (0x41, 0x12, 0x34));
        }

        // Regression test for H1: ChaCha20 HP must handle counter == u32::MAX without panicking.
        let max_counter_sample = [
            0xff, 0xff, 0xff, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c,
        ];
        let hp = PureRustlsHpKey::new(QuicAeadAlg::ChaCha20Poly1305, AeadKey::from([0x33u8; 32]));
        let mut first = 0x41u8;
        let mut pn = [0xaa, 0xbb, 0x00, 0x00];
        hp.encrypt_in_place(&max_counter_sample, &mut first, &mut pn)
            .unwrap();
        hp.decrypt_in_place(&max_counter_sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn[0], pn[1]), (0x41, 0xaa, 0xbb));
    }

    #[test]
    fn quic_session_initial_keys_and_rfc9001_retry_integrity_roundtrip() {
        use quinn_proto::crypto::ClientConfig as _;

        let quic_cfg =
            crate::tls::build_quic_client_config(&["h3".to_string()], false).expect("quic cfg");
        let params = TransportParameters::read(Side::Client, &mut io::Cursor::new(&[][..]))
            .expect("empty transport parameters");
        let session = quic_cfg
            .start_session(1, "example.com", &params)
            .expect("start_session");

        // 1. Initial keys header + packet encrypt/decrypt roundtrip across active crypto provider
        let dcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let client_keys = session.initial_keys(&dcid, Side::Client);
        let server_keys = session.initial_keys(&dcid, Side::Server);

        let header = b"\xc3\x00\x00\x00\x01\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x00\x00\x40\x24\x00\x00\x00\x02";
        let plaintext = b"awgm-core-quic-initial-payload";
        let tag_len = client_keys.packet.local.tag_len();
        assert_eq!(tag_len, AEAD_TAG_LEN);
        let mut pkt = Vec::with_capacity(header.len() + plaintext.len() + tag_len);
        pkt.extend_from_slice(header);
        pkt.extend_from_slice(plaintext);
        pkt.extend_from_slice(&vec![0u8; tag_len]);
        client_keys.packet.local.encrypt(2, &mut pkt, header.len());

        // Apply + remove QUIC header protection on packet number bytes
        let pn_offset = header.len() - 4;
        let orig_first = pkt[0];
        let orig_pn = pkt[pn_offset..pn_offset + 4].to_vec();
        client_keys.header.local.encrypt(pn_offset, &mut pkt);
        assert_ne!(
            (pkt[0], &pkt[pn_offset..pn_offset + 4]),
            (orig_first, orig_pn.as_slice()),
            "QUIC header protection encrypt must mask header/packet-number bytes"
        );
        server_keys.header.remote.decrypt(pn_offset, &mut pkt);
        assert_eq!(pkt[0], orig_first);
        assert_eq!(&pkt[pn_offset..pn_offset + 4], orig_pn.as_slice());

        // Decrypt payload with server remote key
        let mut payload = BytesMut::from(&pkt[header.len()..]);
        server_keys
            .packet
            .remote
            .decrypt(2, &pkt[..header.len()], &mut payload)
            .expect("initial packet decrypt");
        assert_eq!(payload.as_ref(), plaintext);

        // 2. RFC 9001 Appendix A.4 exact Retry Integrity Tag test vector
        let retry_header = hex::decode("ff000000010008f067a5502a4262b5").unwrap();
        let retry_payload = hex::decode("746f6b656e04a265ba2eff4d829058fb3f0f2496ba").unwrap();
        assert!(
            session.is_valid_retry(&dcid, &retry_header, &retry_payload),
            "RFC 9001 Appendix A.4 Retry Integrity Tag must verify"
        );
        let mut tampered = retry_payload.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(
            !session.is_valid_retry(&dcid, &retry_header, &tampered),
            "tampered Retry Integrity Tag must be rejected"
        );
    }

    #[test]
    fn utls_quic_session_initial_keys_retry_and_tls_handshake_with_rustls_quic_server() {
        use base64::Engine;
        use quinn_proto::crypto::ClientConfig as _;
        use rustls::pki_types::PrivateKeyDer;

        let mut scalar = [0u8; 32];
        scalar[31] = 19;
        let sk = crate::tls::parse_ec_p256_private_key(
            &base64::engine::general_purpose::STANDARD.encode(scalar),
        )
        .unwrap();
        let cert = crate::tls::generate_self_signed_p256_cert(&sk).unwrap();
        let mut sec1 = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&scalar);
        sec1.extend_from_slice(&[
            0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]);

        let mut srv_cfg =
            rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], PrivateKeyDer::Sec1(sec1.into()))
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let verifier = crate::tls::build_server_cert_verifier(true, &[], None).unwrap();
        let utls_quic = Arc::new(UtlsQuicClientConfig::new(UtlsClientConfig {
            fingerprint: crate::utls::UtlsFingerprint::Chrome,
            server_name: "quic.test.local".to_string(),
            disable_sni: false,
            alpn: vec!["h3".to_string()],
            verifier,
            client_cert: None,
            ech_config_list: None,
            pq_enabled: true,
            record_fragment: false,
        }));

        let tp = TransportParameters::read(Side::Client, &mut io::Cursor::new(&[][..])).unwrap();
        let mut client = Arc::clone(&utls_quic)
            .start_session(1, "quic.test.local", &tp)
            .expect("start uTLS QUIC session");

        // 1. Verify QUIC v1 Initial keys encrypt/decrypt roundtrip and RFC 9001 Retry Integrity Tag
        let dcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let ck = client.initial_keys(&dcid, Side::Client);
        let sk_init = client.initial_keys(&dcid, Side::Server);
        let hdr = b"\xc3\x00\x00\x00\x01\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x00\x00\x40\x24\x00\x00\x00\x02";
        let pt = b"utls-quic-initial-test";
        let mut pkt = Vec::with_capacity(hdr.len() + pt.len() + AEAD_TAG_LEN);
        pkt.extend_from_slice(hdr);
        pkt.extend_from_slice(pt);
        pkt.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
        ck.packet.local.encrypt(2, &mut pkt, hdr.len());
        let pn_off = hdr.len() - 4;
        let orig_first = pkt[0];
        let orig_pn = pkt[pn_off..pn_off + 4].to_vec();
        ck.header.local.encrypt(pn_off, &mut pkt);
        assert_ne!(
            (pkt[0], &pkt[pn_off..pn_off + 4]),
            (orig_first, orig_pn.as_slice())
        );
        sk_init.header.remote.decrypt(pn_off, &mut pkt);
        assert_eq!(
            (pkt[0], &pkt[pn_off..pn_off + 4]),
            (orig_first, orig_pn.as_slice())
        );
        let mut pay = BytesMut::from(&pkt[hdr.len()..]);
        sk_init
            .packet
            .remote
            .decrypt(2, &pkt[..hdr.len()], &mut pay)
            .unwrap();
        assert_eq!(pay.as_ref(), pt);

        // 2. Drive a full TLS 1.3 QUIC CRYPTO handshake against rustls::quic::ServerConnection!
        let mut server = quic::Connection::Server(
            rustls::quic::ServerConnection::new(Arc::clone(&srv_cfg), quic::Version::V1, vec![])
                .unwrap(),
        );

        let mut c2s = Vec::new();
        assert!(client.write_handshake(&mut c2s).is_none());
        assert!(!c2s.is_empty());

        #[allow(deprecated)]
        server.read_hs(&c2s).unwrap();
        let mut s2c_init = Vec::new();
        let s_hs = server.write_hs(&mut s2c_init);
        assert!(
            s_hs.is_some(),
            "server must emit ServerHello + handshake keys"
        );
        let mut s2c_hs = Vec::new();
        let s_1rtt = server.write_hs(&mut s2c_hs);
        assert!(
            s_1rtt.is_some(),
            "server must emit EE/Cert/CV/Finished + 1-RTT keys"
        );

        // Feed ServerHello -> client yields Handshake keys
        client.read_handshake(&s2c_init).unwrap();
        let mut c2s_noop = Vec::new();
        assert!(client.write_handshake(&mut c2s_noop).is_some());

        // Feed EE/Cert/CV/Finished -> client yields Client Finished + 1-RTT keys and completes!
        assert!(client.read_handshake(&s2c_hs).unwrap());
        let mut c2s_fin = Vec::new();
        let c_1rtt = client.write_handshake(&mut c2s_fin);
        assert!(c_1rtt.is_some());
        assert!(!client.is_handshaking());
        assert!(client.peer_identity().is_some());
        assert!(client.transport_parameters().unwrap().is_some());

        // Feed Client Finished to rustls QUIC server -> server completes too!
        #[allow(deprecated)]
        server.read_hs(&c2s_fin).unwrap();
        assert!(!server.is_handshaking());
        assert_eq!(server.alpn_protocol(), Some(&b"h3"[..]));

        // Verify next_1rtt_keys & export_keying_material match server!
        assert!(client.next_1rtt_keys().is_some());
        let mut c_ekm = [0u8; 32];
        let mut s_ekm = [0u8; 32];
        client
            .export_keying_material(&mut c_ekm, b"EXPORTER-test", b"ctx")
            .unwrap();
        server
            .export_keying_material(&mut s_ekm, b"EXPORTER-test", Some(b"ctx"))
            .unwrap();
        assert_eq!(
            c_ekm, s_ekm,
            "TLS 1.3 QUIC exporter keying material must match"
        );

        // RFC 9001 §6: TLS KeyUpdate (0x18) over QUIC MUST fail with unexpected_message (0x010a)!
        let ku_err = client
            .read_handshake(&[0x18, 0x00, 0x00, 0x01, 0x00])
            .unwrap_err();
        assert_eq!(ku_err.code, TransportErrorCode::crypto(0x0a));

        // RFC 9001 §4.1.4: packing ServerHello + Handshake-level EE in a single Initial CRYPTO frame
        // MUST fail with unexpected_message (0x010a) instead of processing unencrypted Handshake bytes!
        let mut client2 = utls_quic.start_session(1, "quic.test.local", &tp).unwrap();
        let mut srv2 = quic::Connection::Server(
            rustls::quic::ServerConnection::new(srv_cfg, quic::Version::V1, vec![]).unwrap(),
        );
        let mut ch2 = Vec::new();
        assert!(client2.write_handshake(&mut ch2).is_none());
        #[allow(deprecated)]
        srv2.read_hs(&ch2).unwrap();
        let mut packed = Vec::new();
        assert!(srv2.write_hs(&mut packed).is_some());
        assert!(srv2.write_hs(&mut packed).is_some());
        let cross_err = client2.read_handshake(&packed).unwrap_err();
        assert_eq!(cross_err.code, TransportErrorCode::crypto(0x0a));
    }

    #[cfg(not(feature = "aws-lc"))]
    #[test]
    fn provider_cipher_suite_ordering_respects_chacha20_preference_and_keeps_initial_suite() {
        let mut chacha_first = rustls_rustcrypto::provider().cipher_suites;
        pure_quic_suites::order_provider_cipher_suites(&mut chacha_first, true);
        let first_three_cc: Vec<CipherSuite> =
            chacha_first.iter().take(3).map(|cs| cs.suite()).collect();
        assert_eq!(
            first_three_cc,
            vec![
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ],
            "non-HW-AES targets must prefer TLS 1.3 ChaCha20-Poly1305 first"
        );
        // TLS 1.2 ChaCha20 suites must precede TLS 1.2 AES-GCM suites when prefer_chacha20=true
        let tls12_cc: Vec<CipherSuite> = chacha_first.iter().skip(3).map(|cs| cs.suite()).collect();
        let pos_cc_ecdsa = tls12_cc
            .iter()
            .position(|&s| s == CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
            .unwrap();
        let pos_aes_ecdsa = tls12_cc
            .iter()
            .position(|&s| s == CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
            .unwrap();
        assert!(pos_cc_ecdsa < pos_aes_ecdsa);

        let mut aes_first = rustls_rustcrypto::provider().cipher_suites;
        pure_quic_suites::order_provider_cipher_suites(&mut aes_first, false);
        let first_three_aes: Vec<CipherSuite> =
            aes_first.iter().take(3).map(|cs| cs.suite()).collect();
        assert_eq!(
            first_three_aes,
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
            "HW-AES targets must keep TLS 1.3 AES-128-GCM first"
        );

        // QUIC Initial suite lookup must succeed regardless of ChaCha20 vs AES-GCM ordering
        let mut prov = rustls_rustcrypto::provider();
        prov.cipher_suites = pure_quic_suites::quic_enabled_tls13_suites();
        pure_quic_suites::order_provider_cipher_suites(&mut prov.cipher_suites, true);
        let init = find_initial_suite(&prov).expect("QUIC Initial AES-128-GCM suite must be found");
        assert_eq!(
            init.suite.common.suite,
            CipherSuite::TLS13_AES_128_GCM_SHA256
        );
    }

    fn sample_valid_ech_config_list() -> Vec<u8> {
        let mut body = Vec::new();
        body.push(0x42); // config_id
        body.extend_from_slice(&crate::ech::HPKE_KEM_X25519_SHA256.to_be_bytes());
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&[0x11u8; 32]); // X25519 pubkey
        body.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&crate::ech::HPKE_KDF_SHA256.to_be_bytes());
        body.extend_from_slice(&crate::ech::HPKE_AEAD_AES_128_GCM.to_be_bytes());
        body.push(64); // maximum_name_length
        let pub_name = b"cloudflare-ech.com";
        body.push(pub_name.len() as u8);
        body.extend_from_slice(pub_name);
        body.extend_from_slice(&0u16.to_be_bytes()); // extensions len

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&crate::ech::ECH_VERSION.to_be_bytes());
        cfg.extend_from_slice(&(body.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&body);

        let mut list = Vec::new();
        list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        list.extend_from_slice(&cfg);
        list
    }

    #[test]
    fn utls_quic_client_config_isolates_ech_retry_slots_and_validates_retry_configs() {
        let verifier = crate::tls::build_server_cert_verifier(true, &[], None).unwrap();
        let base = UtlsQuicClientConfig::new(UtlsClientConfig {
            fingerprint: crate::utls::UtlsFingerprint::Chrome,
            server_name: "example.com".to_string(),
            disable_sni: false,
            alpn: vec!["h3".to_string()],
            verifier,
            client_cert: None,
            ech_config_list: None,
            pq_enabled: true,
            record_fragment: false,
        });
        let attempt = base.clone_fresh();

        // Empty [0x00, 0x00] or unsupported ECH version must return alert 0x79 (ech_required)
        // WITHOUT storing unusable retry_configs into retry_slot.
        let te_empty = map_utls_handshake_error(
            anyhow::Error::new(crate::utls::EchRejectedError {
                retry_configs: Some(vec![0x00, 0x00]),
            }),
            &attempt.retry_slot,
        );
        assert_eq!(te_empty.code, TransportErrorCode::crypto(0x79));
        assert!(attempt.take_ech_retry_configs().is_none());

        let te_bad = map_utls_handshake_error(
            anyhow::Error::new(crate::utls::EchRejectedError {
                retry_configs: Some(vec![0x00, 0x04, 0xfe, 0x0a, 0x00, 0x00]),
            }),
            &attempt.retry_slot,
        );
        assert_eq!(te_bad.code, TransportErrorCode::crypto(0x79));
        assert!(attempt.take_ech_retry_configs().is_none());

        // Valid ECHConfigList must be captured into the isolated attempt slot and emit alert 0x79.
        let valid_ech = sample_valid_ech_config_list();
        let te_ok = map_utls_handshake_error(
            anyhow::Error::new(crate::utls::EchRejectedError {
                retry_configs: Some(valid_ech.clone()),
            }),
            &attempt.retry_slot,
        );
        assert_eq!(te_ok.code, TransportErrorCode::crypto(0x79));
        assert!(base.take_ech_retry_configs().is_none());
        let taken = attempt
            .take_ech_retry_configs()
            .expect("captured valid retry_configs");
        assert_eq!(taken, valid_ech);
        assert!(attempt.take_ech_retry_configs().is_none());

        let retried = attempt.with_ech_retry_configs(taken.clone());
        assert_eq!(
            retried.cfg.ech_config_list.as_deref(),
            Some(taken.as_slice())
        );
        assert!(retried.take_ech_retry_configs().is_none());
    }
}
