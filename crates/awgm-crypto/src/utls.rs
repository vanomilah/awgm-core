use std::io::{self, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, bail};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand_core::OsRng;
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, tls13_record_nonce};
use crate::ech::{
    EXT_ECH, EXT_ECH_OUTER_EXTENSIONS, HpkeSenderContext, ParsedEchConfig,
    build_grease_ech_extension, compute_ech_inner_padding, encode_ech_outer_extension,
    select_ech_config, verify_hrr_ech_confirmation, verify_server_hello_ech_confirmation,
};
use crate::random_bytes;
use crate::tls::FragmentedTlsStream;

const MAX_TLS_PLAINTEXT: usize = 16_384;
const MAX_TLS_RECORD_LEN: usize = MAX_TLS_PLAINTEXT + 256;
const MAX_HANDSHAKE_BUF: usize = 256 * 1024;
const MAX_DECOMPRESSED_CERT_LEN: usize = 256 * 1024;

pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_SECP521R1: u16 = 0x0019;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;

pub const EXT_SNI: u16 = 0x0000;
pub const EXT_STATUS_REQUEST: u16 = 0x0005;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_SCT: u16 = 0x0012;
pub const EXT_PADDING: u16 = 0x0015;
pub const EXT_EMS: u16 = 0x0017;
pub const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
pub const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
pub const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
pub const EXT_SESSION_TICKET: u16 = 0x0023;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_COOKIE: u16 = 0x002c;
pub const EXT_PSK_MODES: u16 = 0x002d;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const EXT_QUIC_TRANSPORT_PARAMS: u16 = 0x0039;
pub const EXT_ALPS_NEW: u16 = 0x44cd;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Supported browser TLS ClientHello fingerprints (100% compatible with sing-box / Xray `utls.fingerprint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtlsFingerprint {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Edge,
    Qq,
    ThreeSixty,
    Randomized,
}

impl UtlsFingerprint {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "firefox" | "firefox_auto" | "firefox_120" | "firefox_133" => Self::Firefox,
            "safari" | "safari_auto" | "safari_18" => Self::Safari,
            "ios" | "ios_auto" | "ios_14" | "ios_18" => Self::Ios,
            "edge" | "edge_auto" => Self::Edge,
            "qq" => Self::Qq,
            "360" => Self::ThreeSixty,
            "random" | "randomized" | "randomizednoalpn" => Self::Randomized,
            _ => Self::Chrome,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Ios => "ios",
            Self::Edge => "edge",
            Self::Qq => "qq",
            Self::ThreeSixty => "360",
            Self::Randomized => "randomized",
        }
    }

    fn resolve_effective(self) -> Result<(Self, bool)> {
        if self != Self::Randomized {
            let permute = matches!(
                self,
                Self::Chrome | Self::Edge | Self::Qq | Self::ThreeSixty
            );
            return Ok((self, permute));
        }
        let mut r = [0u8; 1];
        random_bytes(&mut r)?;
        let base = match r[0] % 4 {
            0 => Self::Chrome,
            1 => Self::Firefox,
            2 => Self::Safari,
            _ => Self::Edge,
        };
        Ok((base, true))
    }

    fn uses_grease(self) -> bool {
        !matches!(self, Self::Firefox)
    }

    fn uses_grease_ech(self) -> bool {
        matches!(
            self,
            Self::Chrome | Self::Edge | Self::Firefox | Self::Qq | Self::ThreeSixty
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    pub fn from_u16(v: u16) -> Result<Self> {
        match v {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite: {other:#06x}"),
        }
    }

    pub fn wire_id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS13_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS13_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS13_CHACHA20_POLY1305_SHA256",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    pub fn make_aead(self, key: &[u8]) -> Result<AeadCipher> {
        match self {
            Self::Aes128GcmSha256 => {
                let k: [u8; 16] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad AES-128 key"))?;
                Ok(AeadCipher::new_aes128_gcm(&k))
            }
            Self::Aes256GcmSha384 => {
                let k: [u8; 32] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad AES-256 key"))?;
                Ok(AeadCipher::new_aes256_gcm(&k))
            }
            Self::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad ChaCha20 key"))?;
                Ok(AeadCipher::new_chacha20_poly1305(&k))
            }
        }
    }
}

#[derive(Clone)]
pub struct UtlsClientConfig {
    pub fingerprint: UtlsFingerprint,
    pub server_name: String,
    pub disable_sni: bool,
    pub alpn: Vec<String>,
    pub verifier: Arc<dyn ServerCertVerifier>,
    pub client_cert: Option<Arc<dyn ResolvesClientCert>>,
    /// Raw wire `ECHConfigList` (from static config or DNS HTTPS Type 65 RR).
    pub ech_config_list: Option<Vec<u8>>,
    /// Enable Post-Quantum `X25519MLKEM768` (`0x11ec`) hybrid key exchange (default `true`).
    pub pq_enabled: bool,
    /// Fragment the initial TLS ClientHello record into small records (TCP only).
    pub record_fragment: bool,
}

#[derive(Debug, Clone)]
pub struct UtlsConnectionInfo {
    pub cipher_suite: Tls13CipherSuite,
    pub key_exchange_group: u16,
    pub alpn: Option<Vec<u8>>,
    pub ech_accepted: bool,
    pub cert_count: usize,
    pub peer_certificates: Vec<CertificateDer<'static>>,
    pub quic_transport_params: Option<Vec<u8>>,
}

/// Returned by `UtlsTls13Engine` when the server rejects ECH but supplies updated `retry_configs`
/// (RFC 9849 §6.1.6), allowing callers to transparently retry once with fresh ECH keys.
#[derive(Debug, Clone)]
pub struct EchRejectedError {
    pub retry_configs: Option<Vec<u8>>,
}

impl std::fmt::Display for EchRejectedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.retry_configs {
            Some(rc) => write!(
                f,
                "server rejected ECH (provided {} bytes of retry_configs)",
                rc.len()
            ),
            None => write!(f, "server rejected ECH without retry_configs"),
        }
    }
}

impl std::error::Error for EchRejectedError {}

// ---- TLS 1.3 key schedule helpers ----

pub(crate) fn tls13_empty_hash(suite: Tls13CipherSuite) -> Vec<u8> {
    if suite.is_sha384() {
        Sha384::digest([]).to_vec()
    } else {
        Sha256::digest([]).to_vec()
    }
}

pub(crate) fn tls13_hkdf_extract(suite: Tls13CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.to_vec()
    }
}

pub(crate) fn tls13_hkdf_expand_label(
    suite: Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || context.len() > 255 {
        bail!("TLS 1.3 HKDF label/context too long");
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    if suite.is_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| anyhow::anyhow!("invalid TLS 1.3 SHA-384 PRK"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("TLS 1.3 HKDF-SHA384 expand failed"))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| anyhow::anyhow!("invalid TLS 1.3 SHA-256 PRK"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("TLS 1.3 HKDF-SHA256 expand failed"))?;
    }
    Ok(out)
}

fn derive_secret(
    suite: Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    tls13_hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn tls_hmac(suite: Tls13CipherSuite, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("HMAC-SHA384 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("HMAC-SHA256 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

fn derive_traffic_keys(
    suite: Tls13CipherSuite,
    traffic_secret: &[u8],
) -> Result<(AeadCipher, [u8; AEAD_NONCE_LEN])> {
    let key = tls13_hkdf_expand_label(suite, traffic_secret, b"key", &[], suite.key_len())?;
    let iv_vec = tls13_hkdf_expand_label(suite, traffic_secret, b"iv", &[], AEAD_NONCE_LEN)?;
    let mut iv = [0u8; AEAD_NONCE_LEN];
    iv.copy_from_slice(&iv_vec);
    let cipher = suite.make_aead(&key)?;
    Ok((cipher, iv))
}

#[derive(Clone)]
struct DualTranscript {
    sha256: Sha256,
    sha384: Sha384,
}

impl DualTranscript {
    fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha384.update(data);
    }

    fn hash(&self, suite: Tls13CipherSuite) -> Vec<u8> {
        if suite.is_sha384() {
            self.sha384.clone().finalize().to_vec()
        } else {
            self.sha256.clone().finalize().to_vec()
        }
    }

    /// Replaces the running transcript with RFC 8446 §4.4.1 `message_hash(CH1)` for HRR.
    fn replace_with_hrr_message_hash(&mut self, suite: Tls13CipherSuite) {
        let ch1_hash = self.hash(suite);
        let mut next = Self::new();
        let hdr = [0xfe, 0x00, 0x00, ch1_hash.len() as u8];
        next.update(&hdr);
        next.update(&ch1_hash);
        *self = next;
    }
}

// ---- Ephemeral key shares (X25519MLKEM768 + X25519 + secp256r1) ----

struct EphemeralKeyShares {
    x25519_priv: X25519StaticSecret,
    x25519_pub: [u8; 32],
    p256_priv: p256::SecretKey,
    p256_pub: [u8; 65],
    p384_kx: Option<Box<dyn rustls::crypto::ActiveKeyExchange>>,
    /// Separate X25519 key + FIPS 203 ML-KEM-768 keypair for `X25519MLKEM768` (`0x11ec`).
    pq_x25519_priv: Option<X25519StaticSecret>,
    pq_x25519_pub: Option<[u8; 32]>,
    pq_mlkem_dk: Option<Box<DecapsulationKey<MlKem768Params>>>,
    pq_mlkem_ek: Option<Vec<u8>>,
}

impl EphemeralKeyShares {
    fn generate(enable_pq: bool) -> Result<Self> {
        let mut x_priv = [0u8; 32];
        random_bytes(&mut x_priv)?;
        let x25519_priv = X25519StaticSecret::from(x_priv);
        let x25519_pub = X25519PublicKey::from(&x25519_priv).to_bytes();

        let p256_priv = p256::SecretKey::random(&mut OsRng);
        let p256_ep = p256_priv.public_key().to_encoded_point(false);
        let mut p256_pub = [0u8; 65];
        p256_pub.copy_from_slice(p256_ep.as_bytes());

        let (pq_x25519_priv, pq_x25519_pub, pq_mlkem_dk, pq_mlkem_ek) = if enable_pq {
            let mut pq_x = [0u8; 32];
            random_bytes(&mut pq_x)?;
            let sk = X25519StaticSecret::from(pq_x);
            let pk = X25519PublicKey::from(&sk).to_bytes();
            let (dk, ek) = MlKem768::generate(&mut OsRng);
            let ek_bytes = ek.as_bytes().as_slice().to_vec();
            (Some(sk), Some(pk), Some(Box::new(dk)), Some(ek_bytes))
        } else {
            (None, None, None, None)
        };

        Ok(Self {
            x25519_priv,
            x25519_pub,
            p256_priv,
            p256_pub,
            p384_kx: None,
            pq_x25519_priv,
            pq_x25519_pub,
            pq_mlkem_dk,
            pq_mlkem_ek,
        })
    }

    fn key_share_bytes_for_group(&mut self, group: u16) -> Result<Vec<u8>> {
        match group {
            GROUP_X25519 => Ok(self.x25519_pub.to_vec()),
            GROUP_SECP256R1 => Ok(self.p256_pub.to_vec()),
            GROUP_SECP384R1 => {
                if self.p384_kx.is_none() {
                    let prov = crate::tls::crypto_provider();
                    let grp = prov
                        .kx_groups
                        .iter()
                        .find(|g| g.name() == rustls::NamedGroup::secp384r1)
                        .ok_or_else(|| anyhow::anyhow!("secp384r1 KX group unavailable"))?;
                    let kx = grp
                        .start()
                        .map_err(|e| anyhow::anyhow!("secp384r1 keygen failed: {e}"))?;
                    self.p384_kx = Some(kx);
                }
                Ok(self
                    .p384_kx
                    .as_ref()
                    .expect("p384_kx initialized")
                    .pub_key()
                    .to_vec())
            }
            GROUP_X25519_MLKEM768 => {
                let (Some(ek), Some(xpk)) = (&self.pq_mlkem_ek, &self.pq_x25519_pub) else {
                    bail!("X25519MLKEM768 key share not generated");
                };
                // draft-kwiatkowski-tls-ecdhe-mlkem-03 §3.1: ML-KEM-768 ek (1184) || X25519 pk (32)
                let mut out = Vec::with_capacity(ek.len() + 32);
                out.extend_from_slice(ek);
                out.extend_from_slice(xpk);
                Ok(out)
            }
            other => bail!("unsupported key_share group {other:#06x}"),
        }
    }

    fn compute_shared_secret(&mut self, group: u16, server_share: &[u8]) -> Result<Vec<u8>> {
        match group {
            GROUP_X25519 => {
                if server_share.len() != 32 {
                    bail!(
                        "invalid X25519 server key_share length {}",
                        server_share.len()
                    );
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(server_share);
                let ss = self.x25519_priv.diffie_hellman(&X25519PublicKey::from(arr));
                if !ss.was_contributory() {
                    bail!("non-contributory X25519 server key_share");
                }
                Ok(ss.as_bytes().to_vec())
            }
            GROUP_SECP256R1 => {
                let srv_pk = p256::PublicKey::from_sec1_bytes(server_share)
                    .map_err(|_| anyhow::anyhow!("invalid secp256r1 server key_share"))?;
                let ss = p256::ecdh::diffie_hellman(
                    self.p256_priv.to_nonzero_scalar(),
                    srv_pk.as_affine(),
                );
                Ok(ss.raw_secret_bytes().to_vec())
            }
            GROUP_SECP384R1 => {
                let kx = self.p384_kx.take().ok_or_else(|| {
                    anyhow::anyhow!("server selected secp384r1 without client key_share")
                })?;
                let ss = kx
                    .complete(server_share)
                    .map_err(|e| anyhow::anyhow!("invalid secp384r1 server key_share: {e}"))?;
                Ok(ss.secret_bytes().to_vec())
            }
            GROUP_X25519_MLKEM768 => {
                // draft-kwiatkowski-tls-ecdhe-mlkem-03 §3.2: ML-KEM-768 ct (1088) || X25519 pk (32)
                if server_share.len() != 1088 + 32 {
                    bail!(
                        "invalid X25519MLKEM768 server key_share length {}",
                        server_share.len()
                    );
                }
                let (Some(dk), Some(xsk)) = (&self.pq_mlkem_dk, &self.pq_x25519_priv) else {
                    bail!("server selected X25519MLKEM768 without client PQ share");
                };
                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_share[..1088])
                    .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 ciphertext"))?;
                let pq_ss = dk
                    .decapsulate(&ct)
                    .map_err(|_| anyhow::anyhow!("ML-KEM-768 decapsulation failed"))?;
                let mut x_arr = [0u8; 32];
                x_arr.copy_from_slice(&server_share[1088..1120]);
                let x_ss = xsk.diffie_hellman(&X25519PublicKey::from(x_arr));
                if !x_ss.was_contributory() {
                    bail!("non-contributory X25519 component in X25519MLKEM768");
                }
                // Shared secret = ML-KEM-768 ss (32) || X25519 ss (32) = 64 bytes
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(pq_ss.as_slice());
                combined.extend_from_slice(x_ss.as_bytes());
                Ok(combined)
            }
            other => bail!("server selected unsupported key_share group {other:#06x}"),
        }
    }
}

// ---- GREASE & ClientHello builder ----

fn pick_distinct_grease(count: usize) -> Result<Vec<u16>> {
    let mut rnd = [0u8; 16];
    random_bytes(&mut rnd)?;
    let mut indices: [usize; 16] = std::array::from_fn(|i| i);
    for i in (1..16).rev() {
        let j = (rnd[i] as usize) % (i + 1);
        indices.swap(i, j);
    }
    Ok(indices
        .into_iter()
        .take(count)
        .map(|i| GREASE_TABLE[i])
        .collect())
}

fn shuffle_slice<T>(slice: &mut [T]) -> Result<()> {
    if slice.len() <= 1 {
        return Ok(());
    }
    let mut rnd = vec![0u8; slice.len()];
    random_bytes(&mut rnd)?;
    for i in (1..slice.len()).rev() {
        let j = (rnd[i] as usize) % (i + 1);
        slice.swap(i, j);
    }
    Ok(())
}

fn is_ip_literal(s: &str) -> bool {
    let trimmed = s.trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<std::net::IpAddr>().is_ok()
}

fn encode_sni_body(host: &str) -> Vec<u8> {
    let b = host.as_bytes();
    let mut out = Vec::with_capacity(5 + b.len());
    out.extend_from_slice(&((3 + b.len()) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
    out
}

fn encode_alpn_body(alpn: &[String]) -> Option<Vec<u8>> {
    let mut list = Vec::new();
    for p in alpn {
        let pb = p.as_bytes();
        if pb.is_empty() || pb.len() > 255 {
            continue;
        }
        list.push(pb.len() as u8);
        list.extend_from_slice(pb);
    }
    if list.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(2 + list.len());
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    out.extend_from_slice(&list);
    Some(out)
}

fn encode_u16_list(items: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + items.len() * 2);
    out.extend_from_slice(&((items.len() * 2) as u16).to_be_bytes());
    for &v in items {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

fn encode_client_hello_body(
    random: &[u8; 32],
    session_id: &[u8],
    suites: &[u16],
    exts: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>> {
    let sid_len = u8::try_from(session_id.len())
        .map_err(|_| anyhow::anyhow!("ClientHello session_id exceeds u8 length"))?;
    let suites_bytes = u16::try_from(suites.len().saturating_mul(2))
        .map_err(|_| anyhow::anyhow!("ClientHello cipher_suites exceed u16 length"))?;
    let mut exts_total = 0usize;
    for (_, b) in exts {
        u16::try_from(b.len())
            .map_err(|_| anyhow::anyhow!("ClientHello extension body exceeds u16 length"))?;
        exts_total = exts_total.saturating_add(4 + b.len());
    }
    let exts_total_u16 = u16::try_from(exts_total)
        .map_err(|_| anyhow::anyhow!("ClientHello extensions exceed u16 length ({exts_total})"))?;

    let mut body = Vec::with_capacity(
        2 + 32 + 1 + session_id.len() + 2 + suites.len() * 2 + 2 + 2 + exts_total,
    );
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(random);
    body.push(sid_len);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suites_bytes.to_be_bytes());
    for &s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods: null
    body.extend_from_slice(&exts_total_u16.to_be_bytes());
    for (et, eb) in exts {
        body.extend_from_slice(&et.to_be_bytes());
        body.extend_from_slice(&(eb.len() as u16).to_be_bytes());
        body.extend_from_slice(eb);
    }
    Ok(body)
}

fn wrap_handshake_msg(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn browser_cipher_suites(fp: UtlsFingerprint, grease: Option<u16>, is_quic: bool) -> Vec<u16> {
    browser_cipher_suites_for(fp, grease, is_quic, crate::tls::prefer_chacha20_cipher())
}

fn browser_cipher_suites_for(
    fp: UtlsFingerprint,
    grease: Option<u16>,
    is_quic: bool,
    prefer_chacha20: bool,
) -> Vec<u16> {
    let mut suites = Vec::new();
    if let Some(g) = grease {
        suites.push(g);
    }
    if prefer_chacha20 {
        // Real Chrome/BoringSSL (`!EVP_has_aes_hardware()`), Firefox/NSS, and Go `crypto/tls`
        // move ChaCha20-Poly1305 ahead of AES-GCM on CPUs without hardware AES instructions.
        suites.extend_from_slice(&[0x1303, 0x1301, 0x1302]);
        if !is_quic {
            match fp {
                UtlsFingerprint::Firefox => {
                    suites.extend_from_slice(&[
                        0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
                        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
                    ]);
                }
                UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
                    suites.extend_from_slice(&[
                        0xcca9, 0xcca8, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023, 0xc00a,
                        0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
                    ]);
                }
                _ => {
                    suites.extend_from_slice(&[
                        0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c,
                        0x009d, 0x002f, 0x0035,
                    ]);
                }
            }
        }
        return suites;
    }
    match fp {
        UtlsFingerprint::Firefox => {
            suites.extend_from_slice(&[0x1301, 0x1303, 0x1302]);
            if !is_quic {
                suites.extend_from_slice(&[
                    0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014,
                    0x009c, 0x009d, 0x002f, 0x0035,
                ]);
            }
        }
        UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
            suites.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
            if !is_quic {
                suites.extend_from_slice(&[
                    0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023, 0xc00a, 0xc009,
                    0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
                ]);
            }
        }
        _ => {
            // Chrome 131+ / Edge / QQ / 360
            suites.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
            if !is_quic {
                suites.extend_from_slice(&[
                    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                    0x002f, 0x0035,
                ]);
            }
        }
    }
    suites
}

fn inner_tls13_suites_for(fp: UtlsFingerprint, prefer_chacha20: bool) -> Vec<u16> {
    if prefer_chacha20 {
        vec![0x1303, 0x1301, 0x1302]
    } else {
        match fp {
            UtlsFingerprint::Firefox => vec![0x1301, 0x1303, 0x1302],
            _ => vec![0x1301, 0x1302, 0x1303],
        }
    }
}

fn browser_signature_algorithms(fp: UtlsFingerprint) -> &'static [u16] {
    match fp {
        UtlsFingerprint::Firefox => {
            #[cfg(feature = "aws-lc")]
            {
                &[
                    0x0403, // ecdsa_secp256r1_sha256
                    0x0503, // ecdsa_secp384r1_sha384
                    0x0603, // ecdsa_secp521r1_sha512
                    0x0804, // rsa_pss_rsae_sha256
                    0x0805, // rsa_pss_rsae_sha384
                    0x0806, // rsa_pss_rsae_sha512
                    0x0401, // rsa_pkcs1_sha256
                    0x0501, // rsa_pkcs1_sha384
                    0x0601, // rsa_pkcs1_sha512
                    0x0807, // ed25519
                ]
            }
            #[cfg(not(feature = "aws-lc"))]
            {
                &[
                    0x0403, // ecdsa_secp256r1_sha256
                    0x0503, // ecdsa_secp384r1_sha384
                    0x0804, // rsa_pss_rsae_sha256
                    0x0805, // rsa_pss_rsae_sha384
                    0x0806, // rsa_pss_rsae_sha512
                    0x0401, // rsa_pkcs1_sha256
                    0x0501, // rsa_pkcs1_sha384
                    0x0601, // rsa_pkcs1_sha512
                    0x0807, // ed25519
                ]
            }
        }
        UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
            #[cfg(feature = "aws-lc")]
            {
                &[
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603,
                ]
            }
            #[cfg(not(feature = "aws-lc"))]
            {
                &[
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
                ]
            }
        }
        _ => &[
            // Chrome 131+ / Edge
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ],
    }
}

// ---- Unified Synchronous TLS 1.3 uTLS + ECH + PQ Handshake State Machine ----

struct EchAttemptState {
    parsed: ParsedEchConfig,
    hpke_ctx: HpkeSenderContext,
    inner_random: [u8; 32],
    inner_ch1_hs: Vec<u8>,
    inner_transcript: DualTranscript,
    accepted: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertOrCertReq,
    WaitCertVerify,
    WaitServerFinished,
    Connected,
}

#[derive(Debug, Clone)]
pub struct HandshakeKeyUpdate {
    pub suite: Tls13CipherSuite,
    pub client_secret: Vec<u8>,
    pub server_secret: Vec<u8>,
}

/// Pure synchronous TLS 1.3 handshake engine driving BOTH TCP (`UtlsStream`) and QUIC (`UtlsQuicSession`)
/// with authentic browser uTLS fingerprints, real ECH (RFC 9849), Post-Quantum `X25519MLKEM768`,
/// RFC 8879 Brotli/Zlib `CompressedCertificate`, HRR, WebPKI/SPKI verification, and client mTLS.
pub struct UtlsTls13Engine {
    cfg: UtlsClientConfig,
    effective_fp: UtlsFingerprint,
    permute_exts: bool,
    is_quic: bool,
    quic_tp: Option<Vec<u8>>,
    grease: Vec<u16>,
    outer_random: [u8; 32],
    session_id: Vec<u8>,
    key_shares: EphemeralKeyShares,
    ech: Option<EchAttemptState>,

    phase: HandshakePhase,
    hrr_received: bool,
    hrr_suite: Option<Tls13CipherSuite>,
    hrr_group: Option<u16>,
    offered_groups: Vec<u16>,
    sent_key_share_groups: Vec<u16>,
    ch1_ext_order: Vec<u16>,
    ch1_grease_ech: Option<Vec<u8>>,
    sent_grease_ech: bool,
    alps_offered: bool,
    alps_negotiated: bool,
    record_size_limit_offered: bool,
    max_write_plaintext: usize,
    transcript: DualTranscript,
    suite: Option<Tls13CipherSuite>,
    selected_group: Option<u16>,
    handshake_secret: Vec<u8>,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    exporter_master_secret: Vec<u8>,

    alpn: Option<Vec<u8>>,
    server_quic_tp: Option<Vec<u8>>,
    ech_retry_configs: Option<Vec<u8>>,
    cert_req_context: Option<Vec<u8>>,
    cert_req_sig_algs: Vec<SignatureScheme>,
    peer_certs: Vec<CertificateDer<'static>>,
    peer_ocsp: Vec<u8>,

    /// Outbound handshake messages queued for TCP record wrapping or QUIC CRYPTO frames.
    pending_hs_out: Vec<u8>,
    /// Newly derived handshake traffic secrets ready to install.
    pending_hs_keys: Option<HandshakeKeyUpdate>,
    /// Newly derived 1-RTT application traffic secrets ready to install (after client Finished).
    pending_app_keys: Option<HandshakeKeyUpdate>,
}

impl UtlsTls13Engine {
    pub fn new(cfg: UtlsClientConfig, is_quic: bool, quic_tp: Option<Vec<u8>>) -> Result<Self> {
        let (effective_fp, permute_exts) = cfg.fingerprint.resolve_effective()?;
        let grease = pick_distinct_grease(7)?;

        let mut outer_random = [0u8; 32];
        random_bytes(&mut outer_random)?;

        let session_id = if is_quic {
            Vec::new()
        } else {
            let mut sid = vec![0u8; 32];
            random_bytes(&mut sid)?;
            sid
        };

        let key_shares = EphemeralKeyShares::generate(cfg.pq_enabled)?;

        let mut ech_state = None;
        if let Some(ech_wire) = &cfg.ech_config_list {
            let parsed = select_ech_config(ech_wire)?;
            let mut inner_random = [0u8; 32];
            random_bytes(&mut inner_random)?;
            // HPKE sender context will be initialized when building CH1 (we store placeholder after setup)
            ech_state = Some((parsed, inner_random));
        }

        let mut engine = Self {
            cfg,
            effective_fp,
            permute_exts,
            is_quic,
            quic_tp,
            grease,
            outer_random,
            session_id,
            key_shares,
            ech: None,
            phase: HandshakePhase::WaitServerHello,
            hrr_received: false,
            hrr_suite: None,
            hrr_group: None,
            offered_groups: Vec::new(),
            sent_key_share_groups: Vec::new(),
            ch1_ext_order: Vec::new(),
            ch1_grease_ech: None,
            sent_grease_ech: false,
            alps_offered: false,
            alps_negotiated: false,
            record_size_limit_offered: false,
            max_write_plaintext: MAX_TLS_PLAINTEXT,
            transcript: DualTranscript::new(),
            suite: None,
            selected_group: None,
            handshake_secret: Vec::new(),
            client_hs_secret: Vec::new(),
            server_hs_secret: Vec::new(),
            client_app_secret: Vec::new(),
            server_app_secret: Vec::new(),
            exporter_master_secret: Vec::new(),
            alpn: None,
            server_quic_tp: None,
            ech_retry_configs: None,
            cert_req_context: None,
            cert_req_sig_algs: Vec::new(),
            peer_certs: Vec::new(),
            peer_ocsp: Vec::new(),
            pending_hs_out: Vec::new(),
            pending_hs_keys: None,
            pending_app_keys: None,
        };

        engine.emit_client_hello(ech_state, None, None)?;
        Ok(engine)
    }

    fn build_key_share_extension(&mut self, hrr_group: Option<u16>) -> Result<Vec<u8>> {
        let mut entries = Vec::new();
        self.sent_key_share_groups.clear();
        if let Some(group) = hrr_group {
            let share = self.key_shares.key_share_bytes_for_group(group)?;
            entries.extend_from_slice(&group.to_be_bytes());
            entries.extend_from_slice(&(share.len() as u16).to_be_bytes());
            entries.extend_from_slice(&share);
            self.sent_key_share_groups.push(group);
        } else {
            if self.effective_fp.uses_grease() {
                // RFC 8446 §4.2.8 + RFC 8701 §3.1: the GREASE key_share group MUST match
                // the GREASE group advertised in `supported_groups` (OpenSSL strictly enforces this).
                entries.extend_from_slice(&self.grease[1].to_be_bytes());
                entries.extend_from_slice(&1u16.to_be_bytes());
                entries.push(0x00);
            }
            if self.cfg.pq_enabled {
                let pq = self
                    .key_shares
                    .key_share_bytes_for_group(GROUP_X25519_MLKEM768)?;
                entries.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
                entries.extend_from_slice(&(pq.len() as u16).to_be_bytes());
                entries.extend_from_slice(&pq);
                self.sent_key_share_groups.push(GROUP_X25519_MLKEM768);
            }
            let x25519 = self.key_shares.key_share_bytes_for_group(GROUP_X25519)?;
            entries.extend_from_slice(&GROUP_X25519.to_be_bytes());
            entries.extend_from_slice(&(x25519.len() as u16).to_be_bytes());
            entries.extend_from_slice(&x25519);
            self.sent_key_share_groups.push(GROUP_X25519);

            if self.effective_fp == UtlsFingerprint::Firefox {
                let p256 = self.key_shares.key_share_bytes_for_group(GROUP_SECP256R1)?;
                entries.extend_from_slice(&GROUP_SECP256R1.to_be_bytes());
                entries.extend_from_slice(&(p256.len() as u16).to_be_bytes());
                entries.extend_from_slice(&p256);
                self.sent_key_share_groups.push(GROUP_SECP256R1);
            }
        }
        let mut out = Vec::with_capacity(2 + entries.len());
        out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        out.extend_from_slice(&entries);
        Ok(out)
    }

    fn emit_client_hello(
        &mut self,
        initial_ech: Option<(ParsedEchConfig, [u8; 32])>,
        hrr_group: Option<u16>,
        hrr_cookie: Option<&[u8]>,
    ) -> Result<()> {
        let uses_grease = self.effective_fp.uses_grease();
        let outer_suites = browser_cipher_suites(
            self.effective_fp,
            uses_grease.then_some(self.grease[0]),
            self.is_quic,
        );
        let inner_suites =
            inner_tls13_suites_for(self.effective_fp, crate::tls::prefer_chacha20_cipher());

        let is_ech = initial_ech.is_some() || self.ech.is_some();
        let outer_sni: Option<String> = if let Some((ref p, _)) = initial_ech {
            Some(p.public_name.clone())
        } else if let Some(ref e) = self.ech {
            Some(e.parsed.public_name.clone())
        } else if !self.cfg.disable_sni
            && !self.cfg.server_name.is_empty()
            && !is_ip_literal(&self.cfg.server_name)
        {
            Some(self.cfg.server_name.clone())
        } else {
            None
        };

        // Build list of core (non-GREASE, non-padding, non-ECH) extensions
        let mut core_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(18);

        if let Some(sni) = &outer_sni {
            core_exts.push((EXT_SNI, encode_sni_body(sni)));
        }

        // TLS 1.2 legacy extensions (TCP only, omitted in QUIC)
        if !self.is_quic {
            match self.effective_fp {
                UtlsFingerprint::Firefox => {
                    core_exts.push((EXT_EMS, Vec::new()));
                    core_exts.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
                    core_exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
                    core_exts.push((EXT_SESSION_TICKET, Vec::new()));
                    core_exts.push((EXT_RECORD_SIZE_LIMIT, 0x4001u16.to_be_bytes().to_vec()));
                    self.record_size_limit_offered = true;
                }
                UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
                    core_exts.push((EXT_EMS, Vec::new()));
                    core_exts.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
                    core_exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
                    core_exts.push((EXT_SESSION_TICKET, Vec::new()));
                }
                _ => {
                    core_exts.push((EXT_EMS, Vec::new()));
                    core_exts.push((EXT_RENEGOTIATION_INFO, vec![0x00]));
                    core_exts.push((EXT_EC_POINT_FORMATS, vec![0x01, 0x00]));
                    core_exts.push((EXT_SESSION_TICKET, Vec::new()));
                }
            }
        }

        // supported_groups (0x000a)
        let mut groups = Vec::new();
        if uses_grease {
            groups.push(self.grease[1]);
        }
        if self.cfg.pq_enabled {
            groups.push(GROUP_X25519_MLKEM768);
        }
        groups.push(GROUP_X25519);
        groups.push(GROUP_SECP256R1);
        groups.push(GROUP_SECP384R1);
        self.offered_groups = groups
            .iter()
            .copied()
            .filter(|g| !GREASE_TABLE.contains(g))
            .collect();
        core_exts.push((EXT_SUPPORTED_GROUPS, encode_u16_list(&groups)));

        // ALPN (0x0010)
        if let Some(alpn_body) = encode_alpn_body(&self.cfg.alpn) {
            core_exts.push((EXT_ALPN, alpn_body));
        }

        // status_request (0x0005) & signed_certificate_timestamp (0x0012)
        core_exts.push((EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]));
        core_exts.push((EXT_SCT, Vec::new()));

        // signature_algorithms (0x000d)
        core_exts.push((
            EXT_SIGNATURE_ALGORITHMS,
            encode_u16_list(browser_signature_algorithms(self.effective_fp)),
        ));

        // psk_key_exchange_modes (0x002d)
        core_exts.push((EXT_PSK_MODES, vec![0x01, 0x01]));

        // supported_versions (0x002b): TLS 1.3 ONLY (note: our engine speaks TLS 1.3 so we never
        // advertise 0x0303 in outer supported_versions to avoid servers downgrading to TLS 1.2!)
        let mut vers = Vec::new();
        if uses_grease {
            vers.push(self.grease[2]);
        }
        vers.push(0x0304);
        let mut vbody = Vec::with_capacity(1 + vers.len() * 2);
        vbody.push((vers.len() * 2) as u8);
        for v in vers {
            vbody.extend_from_slice(&v.to_be_bytes());
        }
        core_exts.push((EXT_SUPPORTED_VERSIONS, vbody));

        // compress_certificate (0x001b) — RFC 8879
        let cert_comp: &[u8] = match self.effective_fp {
            UtlsFingerprint::Firefox => &[0x04, 0x00, 0x01, 0x00, 0x02], // zlib, brotli
            UtlsFingerprint::Safari | UtlsFingerprint::Ios => &[0x02, 0x00, 0x01], // zlib
            _ => &[0x02, 0x00, 0x02],                                    // brotli (Chrome)
        };
        core_exts.push((EXT_COMPRESS_CERTIFICATE, cert_comp.to_vec()));

        // ALPS (0x44cd) on Chromium when h2 is offered over TCP
        if !self.is_quic
            && matches!(
                self.effective_fp,
                UtlsFingerprint::Chrome | UtlsFingerprint::Edge
            )
            && self.cfg.alpn.iter().any(|a| a == "h2")
        {
            // ALPS payload: u16 list len + u8 "h2" len + b"h2"
            core_exts.push((EXT_ALPS_NEW, vec![0x00, 0x03, 0x02, b'h', b'2']));
            self.alps_offered = true;
        }

        // key_share (0x0033)
        let ks_body = self.build_key_share_extension(hrr_group)?;
        core_exts.push((EXT_KEY_SHARE, ks_body));

        // QUIC transport parameters (0x0039)
        if let Some(tp) = &self.quic_tp {
            core_exts.push((EXT_QUIC_TRANSPORT_PARAMS, tp.clone()));
        }

        // HRR cookie (0x002c)
        if let Some(cookie) = hrr_cookie {
            let mut cbody = Vec::with_capacity(2 + cookie.len());
            cbody.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
            cbody.extend_from_slice(cookie);
            core_exts.push((EXT_COOKIE, cbody));
        }

        // GREASE ECH (0xfe0d) when ECH is not explicitly enabled (RFC 9849 §6.2.1: keep same on CH2)
        if !is_ech && self.effective_fp.uses_grease_ech() {
            let grease_ech = if let Some(ref saved) = self.ch1_grease_ech {
                saved.clone()
            } else {
                let fresh = build_grease_ech_extension()?;
                self.ch1_grease_ech = Some(fresh.clone());
                fresh
            };
            self.sent_grease_ech = true;
            core_exts.push((EXT_ECH, grease_ech));
        }

        // Chrome 110+ / Edge / Randomized Fisher-Yates extension permutation on CH1;
        // RFC 8446 §4.1.2: CH2 after HRR MUST preserve CH1's extension ordering!
        if !self.hrr_received {
            if self.permute_exts {
                shuffle_slice(&mut core_exts)?;
            }
            self.ch1_ext_order = core_exts.iter().map(|(t, _)| *t).collect();
        } else if !self.ch1_ext_order.is_empty() {
            let mut ordered = Vec::with_capacity(core_exts.len());
            for &t in &self.ch1_ext_order {
                if let Some(pos) = core_exts.iter().position(|(et, _)| *et == t) {
                    ordered.push(core_exts.remove(pos));
                }
            }
            ordered.extend(core_exts);
            core_exts = ordered;
        }

        // Assemble outer extensions (leading GREASE + permuted core + optional ECH placeholder + trailing GREASE)
        let mut outer_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(core_exts.len() + 4);
        if uses_grease {
            outer_exts.push((self.grease[4], Vec::new()));
        }
        outer_exts.extend(core_exts);

        if is_ech {
            // Prepare HPKE sender context (fresh on CH1, reused seq=1 on HRR CH2)
            let (enc_bytes, parsed_cfg, inner_random) =
                if let Some((parsed, inner_rand)) = initial_ech {
                    let info = parsed.hpke_info();
                    let (enc, hpke_ctx) = HpkeSenderContext::setup_base(
                        &parsed.public_key,
                        parsed.selected_suite.aead_id,
                        &info,
                    )?;
                    self.ech = Some(EchAttemptState {
                        parsed: parsed.clone(),
                        hpke_ctx,
                        inner_random: inner_rand,
                        inner_ch1_hs: Vec::new(),
                        inner_transcript: DualTranscript::new(),
                        accepted: None,
                    });
                    (enc.to_vec(), parsed, inner_rand)
                } else {
                    let st = self
                        .ech
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("missing ECH state during HRR"))?;
                    // RFC 9849 §5.1: second ClientHello after HRR MUST send empty `enc`!
                    (Vec::new(), st.parsed.clone(), st.inner_random)
                };

            // Determine which outer extensions are shared with ClientHelloInner via `ech_outer_extensions` (0xfd00).
            // Must preserve exact relative order from `outer_exts` and EXCLUDE SNI, supported_versions,
            // ECH, GREASE, padding, and TLS 1.2 legacy extensions.
            let mut shared_types: Vec<u16> = Vec::new();
            let mut shared_ext_pairs: Vec<(u16, Vec<u8>)> = Vec::new();
            for (et, eb) in &outer_exts {
                if matches!(
                    *et,
                    EXT_SUPPORTED_GROUPS
                        | EXT_ALPN
                        | EXT_STATUS_REQUEST
                        | EXT_SCT
                        | EXT_SIGNATURE_ALGORITHMS
                        | EXT_PSK_MODES
                        | EXT_COMPRESS_CERTIFICATE
                        | EXT_RECORD_SIZE_LIMIT
                        | EXT_ALPS_NEW
                        | EXT_KEY_SHARE
                        | EXT_QUIC_TRANSPORT_PARAMS
                        | EXT_COOKIE
                ) {
                    shared_types.push(*et);
                    shared_ext_pairs.push((*et, eb.clone()));
                }
            }

            // Build EncodedClientHelloInner (legacy_session_id = empty) AND reconstructed ClientHelloInner
            // (legacy_session_id = outer session_id, ech_outer_extensions expanded in-place).
            let inner_sni_opt = (!self.cfg.disable_sni
                && !self.cfg.server_name.is_empty()
                && !is_ip_literal(&self.cfg.server_name))
            .then_some(self.cfg.server_name.as_str());

            let mut encoded_inner_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(4);
            let mut expanded_inner_exts: Vec<(u16, Vec<u8>)> =
                Vec::with_capacity(shared_ext_pairs.len() + 3);

            if let Some(sni) = inner_sni_opt {
                let b = encode_sni_body(sni);
                encoded_inner_exts.push((EXT_SNI, b.clone()));
                expanded_inner_exts.push((EXT_SNI, b));
            }

            // Inner supported_versions: strictly TLS 1.3 only [0x02, 0x03, 0x04] (RFC 9849 §5.1)
            let inner_sv = vec![0x02, 0x03, 0x04];
            encoded_inner_exts.push((EXT_SUPPORTED_VERSIONS, inner_sv.clone()));
            expanded_inner_exts.push((EXT_SUPPORTED_VERSIONS, inner_sv));

            if !shared_types.is_empty() {
                let mut oe_body = Vec::with_capacity(1 + shared_types.len() * 2);
                oe_body.push((shared_types.len() * 2) as u8);
                for &t in &shared_types {
                    oe_body.extend_from_slice(&t.to_be_bytes());
                }
                encoded_inner_exts.push((EXT_ECH_OUTER_EXTENSIONS, oe_body));
                expanded_inner_exts.extend(shared_ext_pairs);
            }

            // Inner encrypted_client_hello marker: [0x01] (ClientHelloType::inner)
            encoded_inner_exts.push((EXT_ECH, vec![0x01]));
            expanded_inner_exts.push((EXT_ECH, vec![0x01]));

            let mut encoded_inner =
                encode_client_hello_body(&inner_random, &[], &inner_suites, &encoded_inner_exts)?;
            let pad_len = compute_ech_inner_padding(
                encoded_inner.len(),
                inner_sni_opt.map(str::len),
                parsed_cfg.maximum_name_length,
            );
            encoded_inner.resize(encoded_inner.len() + pad_len, 0);

            let reconstructed_inner_body = encode_client_hello_body(
                &inner_random,
                &self.session_id,
                &inner_suites,
                &expanded_inner_exts,
            )?;
            let reconstructed_inner_hs = wrap_handshake_msg(0x01, &reconstructed_inner_body);

            // Insert placeholder ECH outer extension (payload zeroed) to compute ClientHelloOuterAAD
            let payload_len = encoded_inner.len() + AEAD_TAG_LEN;
            let zero_payload = vec![0u8; payload_len];
            let ech_placeholder = encode_ech_outer_extension(
                parsed_cfg.selected_suite.kdf_id,
                parsed_cfg.selected_suite.aead_id,
                parsed_cfg.config_id,
                &enc_bytes,
                &zero_payload,
            );
            let ech_ext_idx = outer_exts.len();
            outer_exts.push((EXT_ECH, ech_placeholder));

            if uses_grease {
                outer_exts.push((self.grease[5], vec![0x00]));
            }
            maybe_add_padding_ext(
                &mut outer_exts,
                &self.outer_random,
                &self.session_id,
                &outer_suites,
                self.is_quic,
            )?;

            let aad_body = encode_client_hello_body(
                &self.outer_random,
                &self.session_id,
                &outer_suites,
                &outer_exts,
            )?;

            let st = self.ech.as_mut().expect("ech state present");
            let sealed_payload = st.hpke_ctx.seal(&aad_body, &encoded_inner)?;
            debug_assert_eq!(sealed_payload.len(), payload_len);

            outer_exts[ech_ext_idx].1 = encode_ech_outer_extension(
                parsed_cfg.selected_suite.kdf_id,
                parsed_cfg.selected_suite.aead_id,
                parsed_cfg.config_id,
                &enc_bytes,
                &sealed_payload,
            );

            let outer_body = encode_client_hello_body(
                &self.outer_random,
                &self.session_id,
                &outer_suites,
                &outer_exts,
            )?;
            let outer_hs = wrap_handshake_msg(0x01, &outer_body);

            if !self.hrr_received {
                st.inner_ch1_hs = reconstructed_inner_hs.clone();
            }
            st.inner_transcript.update(&reconstructed_inner_hs);
            self.transcript.update(&outer_hs);
            self.pending_hs_out.extend_from_slice(&outer_hs);
        } else {
            if uses_grease {
                outer_exts.push((self.grease[5], vec![0x00]));
            }
            maybe_add_padding_ext(
                &mut outer_exts,
                &self.outer_random,
                &self.session_id,
                &outer_suites,
                self.is_quic,
            )?;
            let outer_body = encode_client_hello_body(
                &self.outer_random,
                &self.session_id,
                &outer_suites,
                &outer_exts,
            )?;
            let outer_hs = wrap_handshake_msg(0x01, &outer_body);
            self.transcript.update(&outer_hs);
            self.pending_hs_out.extend_from_slice(&outer_hs);
        }

        Ok(())
    }

    pub fn take_handshake_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending_hs_out)
    }

    pub fn has_pending_handshake_out(&self) -> bool {
        !self.pending_hs_out.is_empty()
    }

    pub fn take_handshake_keys(&mut self) -> Option<HandshakeKeyUpdate> {
        self.pending_hs_keys.take()
    }

    pub fn has_pending_handshake_keys(&self) -> bool {
        self.pending_hs_keys.is_some()
    }

    pub fn take_application_keys(&mut self) -> Option<HandshakeKeyUpdate> {
        self.pending_app_keys.take()
    }

    pub fn has_pending_application_keys(&self) -> bool {
        self.pending_app_keys.is_some()
    }

    pub fn max_write_plaintext(&self) -> usize {
        self.max_write_plaintext
    }

    pub fn is_connected(&self) -> bool {
        self.phase == HandshakePhase::Connected
    }

    pub fn suite(&self) -> Option<Tls13CipherSuite> {
        self.suite
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn server_quic_transport_params(&self) -> Option<&[u8]> {
        self.server_quic_tp.as_deref()
    }

    pub fn peer_certificates(&self) -> &[CertificateDer<'static>] {
        &self.peer_certs
    }

    pub fn exporter_master_secret(&self) -> &[u8] {
        &self.exporter_master_secret
    }

    pub fn connection_info(&self) -> Option<UtlsConnectionInfo> {
        let suite = self.suite?;
        Some(UtlsConnectionInfo {
            cipher_suite: suite,
            key_exchange_group: self.selected_group.unwrap_or(GROUP_X25519),
            alpn: self.alpn.clone(),
            ech_accepted: self.ech.as_ref().and_then(|e| e.accepted).unwrap_or(false),
            cert_count: self.peer_certs.len(),
            peer_certificates: self.peer_certs.clone(),
            quic_transport_params: self.server_quic_tp.clone(),
        })
    }

    /// Processes a single complete TLS 1.3 handshake message (including its 4-byte `[type, len24]` header).
    pub fn process_handshake_message(&mut self, msg: &[u8]) -> Result<()> {
        if msg.len() < 4 {
            bail!("TLS 1.3 handshake message shorter than 4 bytes");
        }
        let hs_type = msg[0];
        let hs_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
        if 4 + hs_len != msg.len() {
            bail!("TLS 1.3 handshake message length mismatch");
        }
        let body = &msg[4..];

        match self.phase {
            HandshakePhase::WaitServerHello => {
                if hs_type != 0x02 {
                    bail!("expected ServerHello (0x02), got handshake type {hs_type:#04x}");
                }
                self.handle_server_hello(msg, body)?;
            }
            HandshakePhase::WaitEncryptedExtensions => {
                if hs_type != 0x08 {
                    bail!("expected EncryptedExtensions (0x08), got {hs_type:#04x}");
                }
                self.transcript.update(msg);
                self.handle_encrypted_extensions(body)?;
                self.phase = HandshakePhase::WaitCertOrCertReq;
            }
            HandshakePhase::WaitCertOrCertReq => match hs_type {
                0x0d => {
                    if self.cert_req_context.is_some() {
                        bail!("duplicate TLS 1.3 CertificateRequest (0x0d)");
                    }
                    // CertificateRequest (optional, e.g. Cloudflare WARP MASQUE mTLS)
                    self.transcript.update(msg);
                    self.handle_certificate_request(body)?;
                }
                0x0b => {
                    self.transcript.update(msg);
                    self.parse_certificate_body(body)?;
                    self.phase = HandshakePhase::WaitCertVerify;
                }
                0x19 => {
                    // RFC 8879 CompressedCertificate: transcript hashes the compressed wire message!
                    self.transcript.update(msg);
                    let decompressed = decompress_certificate_body(body)?;
                    self.parse_certificate_body(&decompressed)?;
                    self.phase = HandshakePhase::WaitCertVerify;
                }
                other => {
                    bail!(
                        "expected Certificate (0x0b), CompressedCertificate (0x19), or CertificateRequest (0x0d), got {other:#04x}"
                    );
                }
            },
            HandshakePhase::WaitCertVerify => {
                if hs_type != 0x0f {
                    bail!("expected CertificateVerify (0x0f), got {hs_type:#04x}");
                }
                let suite = self.suite.ok_or_else(|| anyhow::anyhow!("missing suite"))?;
                let th_before_cv = self.transcript.hash(suite);
                self.verify_server_cert_and_sig(body, &th_before_cv)?;
                self.transcript.update(msg);
                self.phase = HandshakePhase::WaitServerFinished;
            }
            HandshakePhase::WaitServerFinished => {
                if hs_type != 0x14 {
                    bail!("expected Finished (0x14), got {hs_type:#04x}");
                }
                self.handle_server_finished(msg, body)?;
            }
            HandshakePhase::Connected => match hs_type {
                0x04 => {
                    // NewSessionTicket — safely ignored (no 0-RTT PSK reuse)
                }
                0x18 => {
                    // RFC 9001 §6: TLS KeyUpdate MUST NOT be used over QUIC!
                    if self.is_quic {
                        bail!("TLS KeyUpdate (0x18) is forbidden over QUIC (RFC 9001 §6)");
                    }
                }
                other => {
                    bail!("unexpected post-handshake TLS 1.3 message type {other:#04x}");
                }
            },
        }
        Ok(())
    }

    fn handle_server_hello(&mut self, full_msg: &[u8], body: &[u8]) -> Result<()> {
        if body.len() < 2 + 32 + 1 {
            bail!("ServerHello too short");
        }
        // RFC 8446 §4.1.3: ServerHello / HRR legacy_version MUST be 0x0303
        if body[0..2] != [0x03, 0x03] {
            bail!(
                "invalid ServerHello legacy_version {:02x}{:02x}",
                body[0],
                body[1]
            );
        }
        let is_hrr = body[2..34] == HELLO_RETRY_REQUEST_RANDOM;
        let sid_len = body[34] as usize;
        let mut pos = 35 + sid_len;
        if pos + 3 > body.len() {
            bail!("ServerHello truncated after session_id");
        }
        // RFC 8446 §4.1.3: ServerHello / HRR MUST echo the exact legacy_session_id from ClientHello
        if &body[35..35 + sid_len] != self.session_id.as_slice() {
            bail!("ServerHello legacy_session_id_echo mismatch");
        }
        let suite_u16 = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let suite = Tls13CipherSuite::from_u16(suite_u16)?;
        pos += 2;
        if body[pos] != 0 {
            bail!("non-zero compression method in ServerHello");
        }
        pos += 1;
        if pos + 2 > body.len() {
            bail!("ServerHello missing extensions");
        }
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + ext_len != body.len() {
            bail!("ServerHello extensions length mismatch");
        }

        let mut negotiated_tls13 = false;
        let mut key_share_group: Option<u16> = None;
        let mut key_share_data: Option<&[u8]> = None;
        let mut cookie: Option<&[u8]> = None;
        let mut hrr_ech_val_offset_in_hs: Option<usize> = None;
        let mut seen_exts: Vec<u16> = Vec::with_capacity(8);

        let end = pos + ext_len;
        while pos < end {
            if pos + 4 > end {
                bail!("truncated ServerHello extension");
            }
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > end {
                bail!("truncated ServerHello extension body");
            }
            if seen_exts.contains(&et) {
                bail!("duplicate ServerHello extension {et:#06x}");
            }
            seen_exts.push(et);
            let eb = &body[pos..pos + el];
            match et {
                EXT_SUPPORTED_VERSIONS => {
                    if el != 2 || eb != [0x03, 0x04] {
                        bail!("server did not negotiate TLS 1.3 (0x0304)");
                    }
                    negotiated_tls13 = true;
                }
                EXT_KEY_SHARE => {
                    if is_hrr {
                        if el != 2 {
                            bail!("invalid HRR key_share extension length {el}");
                        }
                        key_share_group = Some(u16::from_be_bytes([eb[0], eb[1]]));
                    } else {
                        if el < 4 {
                            bail!("invalid ServerHello key_share length {el}");
                        }
                        let g = u16::from_be_bytes([eb[0], eb[1]]);
                        let kl = u16::from_be_bytes([eb[2], eb[3]]) as usize;
                        if 4 + kl != el {
                            bail!("truncated ServerHello key_share data");
                        }
                        key_share_group = Some(g);
                        key_share_data = Some(&eb[4..4 + kl]);
                    }
                }
                EXT_COOKIE => {
                    if !is_hrr {
                        bail!("illegal cookie extension in non-HRR ServerHello");
                    }
                    if el < 2 {
                        bail!("truncated HRR cookie extension");
                    }
                    let cl = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                    if cl == 0 || 2 + cl != el {
                        bail!("malformed HRR cookie extension length");
                    }
                    cookie = Some(&eb[2..2 + cl]);
                }
                EXT_ECH => {
                    if !is_hrr {
                        bail!("illegal encrypted_client_hello extension in non-HRR ServerHello");
                    }
                    if self.ech.is_none() && !self.sent_grease_ech {
                        bail!("unsolicited encrypted_client_hello extension in HRR");
                    }
                    if el != 8 {
                        bail!("invalid HRR encrypted_client_hello length {el} (expected 8)");
                    }
                    // 4 bytes of handshake header + pos offset inside body
                    hrr_ech_val_offset_in_hs = Some(4 + pos);
                }
                other => {
                    bail!("unexpected or unoffered ServerHello/HRR extension {other:#06x}");
                }
            }
            pos += el;
        }

        if !negotiated_tls13 {
            bail!("server did not negotiate TLS 1.3 (0x0304)");
        }

        if is_hrr {
            if self.hrr_received {
                bail!("received duplicate HelloRetryRequest");
            }
            if key_share_group.is_none() && cookie.is_none() {
                bail!("HRR requested neither a key_share group nor a cookie");
            }
            if let Some(req_g) = key_share_group {
                if !self.offered_groups.contains(&req_g) {
                    bail!("HRR requested unoffered key_share group {req_g:#06x}");
                }
                // RFC 8446 §4.2.8: HRR MUST NOT request a key_share group already sent in CH1
                if self.sent_key_share_groups.contains(&req_g) {
                    bail!("HRR requested key_share group {req_g:#06x} already sent in ClientHello");
                }
            }
            self.hrr_received = true;
            self.hrr_suite = Some(suite);
            self.hrr_group = key_share_group;

            // Check ECH HRR confirmation if ECH is active
            if let Some(st) = self.ech.as_mut() {
                let accepted = if let Some(off) = hrr_ech_val_offset_in_hs {
                    verify_hrr_ech_confirmation(
                        suite.is_sha384(),
                        &st.inner_random,
                        &st.inner_ch1_hs,
                        full_msg,
                        off,
                    )?
                } else {
                    false
                };
                st.accepted = Some(accepted);
                if accepted {
                    st.inner_transcript.replace_with_hrr_message_hash(suite);
                    st.inner_transcript.update(full_msg);
                }
            }

            self.transcript.replace_with_hrr_message_hash(suite);
            self.transcript.update(full_msg);

            // Emit second ClientHello matching the requested group & cookie
            self.emit_client_hello(None, key_share_group, cookie)?;
            return Ok(());
        }

        // Standard ServerHello
        if self.hrr_received {
            if self.hrr_suite != Some(suite) {
                bail!("ServerHello cipher suite does not match HelloRetryRequest");
            }
            if let Some(req_g) = self.hrr_group
                && key_share_group != Some(req_g)
            {
                bail!("ServerHello key_share group does not match HelloRetryRequest");
            }
        }
        let group = key_share_group
            .ok_or_else(|| anyhow::anyhow!("ServerHello missing key_share extension"))?;
        // RFC 8446 §4.2.8: ServerHello key_share group MUST be one we actually sent in ClientHello
        if !self.sent_key_share_groups.contains(&group) {
            bail!("ServerHello selected unsent key_share group {group:#06x}");
        }
        let srv_share = key_share_data
            .ok_or_else(|| anyhow::anyhow!("ServerHello missing key_share payload"))?;
        let shared_secret = self.key_shares.compute_shared_secret(group, srv_share)?;

        // Check ECH ServerHello confirmation (RFC 9849 §7.2 / §7.2.1)
        if let Some(st) = self.ech.as_mut()
            && st.accepted != Some(false)
        {
            let hrr_accepted = self.hrr_received && st.accepted == Some(true);
            let inner_pre = if self.hrr_received {
                // For HRR + ECH accepted, `st.inner_transcript` already contains
                // `message_hash(CH1_inner) || HRR || CH2_inner`. We verify using a cloned hasher.
                let mut sh_zeroed = full_msg.to_vec();
                sh_zeroed[4 + 2 + 24..4 + 2 + 32].fill(0);
                let mut t_conf = st.inner_transcript.clone();
                t_conf.update(&sh_zeroed);
                let th = t_conf.hash(suite);
                let expected = crate::ech::compute_ech_accept_confirmation(
                    suite.is_sha384(),
                    &st.inner_random,
                    &th,
                    false,
                )?;
                bool::from(expected.ct_eq(&full_msg[4 + 2 + 24..4 + 2 + 32]))
            } else {
                verify_server_hello_ech_confirmation(
                    suite.is_sha384(),
                    &st.inner_random,
                    &st.inner_ch1_hs,
                    full_msg,
                )?
            };
            if hrr_accepted && !inner_pre {
                bail!("ECH accepted in HRR but rejected in ServerHello (RFC 9849 §7.2.1)");
            }
            st.accepted = Some(inner_pre);
            if inner_pre {
                // Switch active transcript to ClientHelloInner!
                self.transcript = st.inner_transcript.clone();
            }
        }

        self.transcript.update(full_msg);
        let th_sh = self.transcript.hash(suite);

        // RFC 8446 §7.1 Key Schedule
        let zero_key = vec![0u8; suite.hash_len()];
        let early_secret = tls13_hkdf_extract(suite, &zero_key, &zero_key);
        let derived_early =
            derive_secret(suite, &early_secret, b"derived", &tls13_empty_hash(suite))?;
        let handshake_secret = tls13_hkdf_extract(suite, &derived_early, &shared_secret);

        let client_hs_secret = derive_secret(suite, &handshake_secret, b"c hs traffic", &th_sh)?;
        let server_hs_secret = derive_secret(suite, &handshake_secret, b"s hs traffic", &th_sh)?;

        self.suite = Some(suite);
        self.selected_group = Some(group);
        self.handshake_secret = handshake_secret;
        self.client_hs_secret = client_hs_secret.clone();
        self.server_hs_secret = server_hs_secret.clone();
        self.pending_hs_keys = Some(HandshakeKeyUpdate {
            suite,
            client_secret: client_hs_secret,
            server_secret: server_hs_secret,
        });
        self.phase = HandshakePhase::WaitEncryptedExtensions;
        Ok(())
    }

    fn handle_encrypted_extensions(&mut self, body: &[u8]) -> Result<()> {
        if body.len() < 2 {
            bail!("EncryptedExtensions too short");
        }
        let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        if 2 + ext_len != body.len() {
            bail!("EncryptedExtensions length mismatch");
        }
        let mut pos = 2;
        let end = 2 + ext_len;
        let mut seen_exts: Vec<u16> = Vec::with_capacity(8);
        while pos < end {
            if pos + 4 > end {
                bail!("truncated EncryptedExtensions item");
            }
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > end {
                bail!("truncated EncryptedExtensions body");
            }
            if seen_exts.contains(&et) {
                bail!("duplicate EncryptedExtensions item {et:#06x}");
            }
            seen_exts.push(et);
            let eb = &body[pos..pos + el];
            match et {
                EXT_ALPN => {
                    if el < 3 || self.cfg.alpn.is_empty() {
                        bail!("invalid or unsolicited ALPN extension in EncryptedExtensions");
                    }
                    let list_len = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                    let proto_len = eb[2] as usize;
                    if 2 + list_len != el || proto_len == 0 || 3 + proto_len != el {
                        bail!("malformed server ALPN extension in EncryptedExtensions");
                    }
                    let proto = &eb[3..3 + proto_len];
                    if !self.cfg.alpn.iter().any(|a| a.as_bytes() == proto) {
                        bail!("server selected unoffered ALPN protocol");
                    }
                    self.alpn = Some(proto.to_vec());
                }
                EXT_ALPS_NEW => {
                    if !self.alps_offered {
                        bail!("unsolicited ALPS (0x44cd) extension in EncryptedExtensions");
                    }
                    self.alps_negotiated = true;
                }
                EXT_RECORD_SIZE_LIMIT => {
                    if !self.record_size_limit_offered || el != 2 {
                        bail!("invalid or unsolicited record_size_limit in EncryptedExtensions");
                    }
                    let limit = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                    if limit < 64 {
                        bail!("invalid server record_size_limit {limit} (< 64)");
                    }
                    // RFC 8449 §4: in TLS 1.3 the limit includes the 1-byte inner content type.
                    self.max_write_plaintext = (limit - 1).min(MAX_TLS_PLAINTEXT);
                }
                EXT_QUIC_TRANSPORT_PARAMS => {
                    if !self.is_quic {
                        bail!("unsolicited quic_transport_parameters on non-QUIC TLS connection");
                    }
                    self.server_quic_tp = Some(eb.to_vec());
                }
                EXT_ECH => {
                    // RFC 9849 §7.2: retry_configs MUST NOT be sent when ECH was accepted,
                    // nor when neither real ECH nor GREASE ECH was advertised.
                    if self.ech.as_ref().is_some_and(|e| e.accepted == Some(true)) {
                        bail!(
                            "server sent ECH retry_configs in EncryptedExtensions after accepting ECH"
                        );
                    }
                    if self.ech.is_none() && !self.sent_grease_ech {
                        bail!("unsolicited ECH extension in EncryptedExtensions");
                    }
                    if self.ech.is_some() {
                        self.ech_retry_configs = Some(eb.to_vec());
                    }
                }
                _ => {}
            }
            pos += el;
        }
        // draft-vvv-tls-alps §4: ALPS was only offered for `"h2"`
        if self.alps_negotiated && self.alpn.as_deref() != Some(b"h2") {
            bail!("server negotiated ALPS (0x44cd) without selecting ALPN 'h2'");
        }
        // RFC 9001 §8.2: QUIC servers MUST send quic_transport_parameters in EncryptedExtensions
        if self.is_quic && self.server_quic_tp.is_none() {
            bail!("QUIC server omitted quic_transport_parameters in EncryptedExtensions");
        }
        Ok(())
    }

    fn handle_certificate_request(&mut self, body: &[u8]) -> Result<()> {
        if body.is_empty() {
            bail!("empty CertificateRequest");
        }
        let ctx_len = body[0] as usize;
        if 1 + ctx_len + 2 > body.len() {
            bail!("truncated CertificateRequest");
        }
        let ctx = body[1..1 + ctx_len].to_vec();
        let mut pos = 1 + ctx_len;
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if pos + ext_len != body.len() {
            bail!("CertificateRequest extensions length mismatch");
        }
        let end = pos + ext_len;
        let mut schemes = Vec::new();
        while pos < end {
            if pos + 4 > end {
                bail!("truncated CertificateRequest extension");
            }
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > end {
                bail!("truncated CertificateRequest extension body");
            }
            let eb = &body[pos..pos + el];
            if et == EXT_SIGNATURE_ALGORITHMS && el >= 2 {
                let list_len = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                if 2 + list_len <= el && list_len.is_multiple_of(2) {
                    for chunk in eb[2..2 + list_len].as_chunks::<2>().0 {
                        let code = u16::from_be_bytes(*chunk);
                        schemes.push(SignatureScheme::from(code));
                    }
                }
            }
            pos += el;
        }
        self.cert_req_context = Some(ctx);
        self.cert_req_sig_algs = schemes;
        Ok(())
    }

    fn parse_certificate_body(&mut self, body: &[u8]) -> Result<()> {
        if body.len() < 4 {
            bail!("Certificate message too short");
        }
        let ctx_len = body[0] as usize;
        // RFC 8446 §4.4.2: server Certificate request_context MUST be empty (length 0)
        if ctx_len != 0 {
            bail!("non-empty certificate_request_context ({ctx_len}) in server Certificate");
        }
        let mut pos = 1;
        if pos + 3 > body.len() {
            bail!("Certificate message truncated before cert list");
        }
        let list_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        if pos + list_len != body.len() {
            bail!("Certificate list length mismatch");
        }
        let end = pos + list_len;
        self.peer_certs.clear();
        self.peer_ocsp.clear();
        while pos < end {
            if pos + 3 > end {
                bail!("truncated CertificateEntry");
            }
            let cert_len = ((body[pos] as usize) << 16)
                | ((body[pos + 1] as usize) << 8)
                | (body[pos + 2] as usize);
            pos += 3;
            if pos + cert_len + 2 > end {
                bail!("truncated Certificate DER bytes");
            }
            let cert_der = body[pos..pos + cert_len].to_vec();
            pos += cert_len;

            let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            if pos + ext_len > end {
                bail!("truncated CertificateEntry extensions");
            }
            // Extract OCSP response from end-entity certificate entry if present
            if self.peer_certs.is_empty() {
                let mut ep = pos;
                let eend = pos + ext_len;
                while ep + 4 <= eend {
                    let et = u16::from_be_bytes([body[ep], body[ep + 1]]);
                    let el = u16::from_be_bytes([body[ep + 2], body[ep + 3]]) as usize;
                    ep += 4;
                    if ep + el > eend {
                        break;
                    }
                    if et == EXT_STATUS_REQUEST && el >= 4 && body[ep] == 1 {
                        let ocsp_len = ((body[ep + 1] as usize) << 16)
                            | ((body[ep + 2] as usize) << 8)
                            | (body[ep + 3] as usize);
                        if 4 + ocsp_len <= el {
                            self.peer_ocsp = body[ep + 4..ep + 4 + ocsp_len].to_vec();
                        }
                    }
                    ep += el;
                }
            }
            pos += ext_len;
            self.peer_certs.push(CertificateDer::from(cert_der));
        }
        if self.peer_certs.is_empty() {
            bail!("server sent empty Certificate list");
        }
        Ok(())
    }

    fn verify_server_cert_and_sig(&self, cv_body: &[u8], transcript_hash: &[u8]) -> Result<()> {
        if cv_body.len() < 4 {
            bail!("CertificateVerify too short");
        }
        let scheme_u16 = u16::from_be_bytes([cv_body[0], cv_body[1]]);
        let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
        if 4 + sig_len != cv_body.len() {
            bail!("CertificateVerify signature length mismatch");
        }
        let sig_bytes = &cv_body[4..4 + sig_len];
        let scheme = SignatureScheme::from(scheme_u16);

        let effective_host = match &self.ech {
            Some(st) if st.accepted == Some(false) => st.parsed.public_name.as_str(),
            _ => self.cfg.server_name.as_str(),
        };
        let clean_host = effective_host.trim_start_matches('[').trim_end_matches(']');
        let server_name = ServerName::try_from(clean_host.to_string()).map_err(|_| {
            anyhow::anyhow!("invalid server_name '{effective_host}' for cert check")
        })?;

        let end_entity = &self.peer_certs[0];
        let intermediates = &self.peer_certs[1..];
        self.cfg
            .verifier
            .verify_server_cert(
                end_entity,
                intermediates,
                &server_name,
                &self.peer_ocsp,
                UnixTime::now(),
            )
            .map_err(|e| anyhow::anyhow!("server certificate verification failed: {e}"))?;

        let mut signed_content = Vec::with_capacity(64 + 34 + transcript_hash.len());
        signed_content.extend_from_slice(&[0x20u8; 64]);
        signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
        signed_content.extend_from_slice(transcript_hash);

        // RFC 8446 §4.2.3: reject legacy RSA PKCS#1 v1.5 / SHA-1 schemes in TLS 1.3 CertificateVerify
        // and honor the configured ServerCertVerifier's allowed signature schemes.
        if !matches!(
            scheme,
            SignatureScheme::ECDSA_NISTP256_SHA256
                | SignatureScheme::ECDSA_NISTP384_SHA384
                | SignatureScheme::ECDSA_NISTP521_SHA512
                | SignatureScheme::RSA_PSS_SHA256
                | SignatureScheme::RSA_PSS_SHA384
                | SignatureScheme::RSA_PSS_SHA512
                | SignatureScheme::ED25519
                | SignatureScheme::ED448
        ) {
            bail!("disallowed TLS 1.3 CertificateVerify signature scheme {scheme:?}");
        }
        if !self
            .cfg
            .verifier
            .supported_verify_schemes()
            .contains(&scheme)
        {
            bail!("ServerCertVerifier does not allow TLS 1.3 signature scheme {scheme:?}");
        }
        // Note: `rustls::DigitallySignedStruct::new` is `pub(crate)` in rustls 0.23, so we verify
        // via `webpki::EndEntityCert` using the active provider's verified algorithm table.
        let provider = crate::tls::crypto_provider();
        let alg = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(s, _)| *s == scheme)
            .and_then(|(_, list)| list.first().copied())
            .ok_or_else(|| anyhow::anyhow!("unsupported TLS 1.3 signature scheme {scheme:?}"))?;
        let ee = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|e| anyhow::anyhow!("failed to parse server end-entity certificate: {e:?}"))?;
        ee.verify_signature(alg, &signed_content, sig_bytes)
            .map_err(|e| anyhow::anyhow!("server CertificateVerify signature invalid: {e:?}"))?;
        Ok(())
    }

    fn handle_server_finished(&mut self, full_msg: &[u8], body: &[u8]) -> Result<()> {
        let suite = self.suite.ok_or_else(|| anyhow::anyhow!("missing suite"))?;
        let th_before_fin = self.transcript.hash(suite);
        let finished_key = tls13_hkdf_expand_label(
            suite,
            &self.server_hs_secret,
            b"finished",
            &[],
            suite.hash_len(),
        )?;
        let expected_mac = tls_hmac(suite, &finished_key, &th_before_fin)?;
        if body.len() != expected_mac.len() || !bool::from(expected_mac.ct_eq(body)) {
            bail!("server Finished verify_data mismatch");
        }
        self.transcript.update(full_msg);
        let th_after_sfin = self.transcript.hash(suite);

        // If ECH was attempted and rejected by the server, we have now verified the outer
        // public_name's certificate and Finished — fail closed with `EchRejectedError` carrying
        // any `retry_configs` so the caller can retry once with fresh ECH keys (RFC 9849 §6.1.6).
        if let Some(st) = &self.ech
            && st.accepted != Some(true)
        {
            return Err(anyhow::Error::new(EchRejectedError {
                retry_configs: self.ech_retry_configs.clone(),
            }));
        }

        // Derive master secret & 1-RTT application traffic secrets (RFC 8446 §7.1)
        let derived_hs = derive_secret(
            suite,
            &self.handshake_secret,
            b"derived",
            &tls13_empty_hash(suite),
        )?;
        let zero_key = vec![0u8; suite.hash_len()];
        let master_secret = tls13_hkdf_extract(suite, &derived_hs, &zero_key);
        let client_app_secret =
            derive_secret(suite, &master_secret, b"c ap traffic", &th_after_sfin)?;
        let server_app_secret =
            derive_secret(suite, &master_secret, b"s ap traffic", &th_after_sfin)?;
        let exporter_master_secret =
            derive_secret(suite, &master_secret, b"exp master", &th_after_sfin)?;

        // draft-vvv-tls-alps: if server echoed ALPS (`0x44cd`) in Server EncryptedExtensions,
        // emit Client EncryptedExtensions (`0x08`) carrying empty ALPS settings (`0x44cd`)
        // hashed into the transcript BEFORE optional Client Certificate and Client Finished.
        if self.alps_negotiated {
            let cee_hs = wrap_handshake_msg(0x08, &[0x00, 0x04, 0x44, 0xcd, 0x00, 0x00]);
            self.transcript.update(&cee_hs);
            self.pending_hs_out.extend_from_slice(&cee_hs);
        }

        // Optional client Certificate + CertificateVerify when server sent CertificateRequest (mTLS)
        if let Some(req_ctx) = self.cert_req_context.take() {
            let resolved = self
                .cfg
                .client_cert
                .as_ref()
                .and_then(|r| r.resolve(&[], &self.cert_req_sig_algs));
            if let Some(certified_key) = resolved {
                // Build client Certificate message (0x0b)
                let mut cert_list = Vec::new();
                for c in &certified_key.cert {
                    let cl = c.as_ref().len();
                    cert_list.push(((cl >> 16) & 0xff) as u8);
                    cert_list.push(((cl >> 8) & 0xff) as u8);
                    cert_list.push((cl & 0xff) as u8);
                    cert_list.extend_from_slice(c.as_ref());
                    cert_list.extend_from_slice(&[0x00, 0x00]); // empty per-cert extensions
                }
                let mut cert_body = Vec::with_capacity(1 + req_ctx.len() + 3 + cert_list.len());
                cert_body.push(req_ctx.len() as u8);
                cert_body.extend_from_slice(&req_ctx);
                let ll = cert_list.len();
                cert_body.push(((ll >> 16) & 0xff) as u8);
                cert_body.push(((ll >> 8) & 0xff) as u8);
                cert_body.push((ll & 0xff) as u8);
                cert_body.extend_from_slice(&cert_list);
                let cert_hs = wrap_handshake_msg(0x0b, &cert_body);
                self.transcript.update(&cert_hs);
                self.pending_hs_out.extend_from_slice(&cert_hs);

                // Sign client CertificateVerify (0x0f)
                if let Some(signer) = certified_key.key.choose_scheme(&self.cert_req_sig_algs) {
                    let th_ccert = self.transcript.hash(suite);
                    let mut to_sign = Vec::with_capacity(64 + 34 + th_ccert.len());
                    to_sign.extend_from_slice(&[0x20u8; 64]);
                    to_sign.extend_from_slice(b"TLS 1.3, client CertificateVerify\x00");
                    to_sign.extend_from_slice(&th_ccert);
                    let sig = signer.sign(&to_sign).map_err(|e| {
                        anyhow::anyhow!("client CertificateVerify sign failed: {e}")
                    })?;
                    let scheme_u16: u16 = signer.scheme().into();
                    let mut cv_body = Vec::with_capacity(4 + sig.len());
                    cv_body.extend_from_slice(&scheme_u16.to_be_bytes());
                    cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                    cv_body.extend_from_slice(&sig);
                    let cv_hs = wrap_handshake_msg(0x0f, &cv_body);
                    self.transcript.update(&cv_hs);
                    self.pending_hs_out.extend_from_slice(&cv_hs);
                } else {
                    bail!(
                        "client certificate has no compatible signature scheme for server CertificateRequest"
                    );
                }
            } else {
                // RFC 8446 §4.4.2: send empty Certificate list when no client cert is configured
                let mut cert_body = Vec::with_capacity(1 + req_ctx.len() + 3);
                cert_body.push(req_ctx.len() as u8);
                cert_body.extend_from_slice(&req_ctx);
                cert_body.extend_from_slice(&[0x00, 0x00, 0x00]);
                let cert_hs = wrap_handshake_msg(0x0b, &cert_body);
                self.transcript.update(&cert_hs);
                self.pending_hs_out.extend_from_slice(&cert_hs);
            }
        }

        // Build client Finished (0x14)
        let th_cfin = self.transcript.hash(suite);
        let c_fin_key = tls13_hkdf_expand_label(
            suite,
            &self.client_hs_secret,
            b"finished",
            &[],
            suite.hash_len(),
        )?;
        let c_verify_data = tls_hmac(suite, &c_fin_key, &th_cfin)?;
        let cfin_hs = wrap_handshake_msg(0x14, &c_verify_data);
        self.transcript.update(&cfin_hs);
        self.pending_hs_out.extend_from_slice(&cfin_hs);

        self.client_app_secret = client_app_secret.clone();
        self.server_app_secret = server_app_secret.clone();
        self.exporter_master_secret = exporter_master_secret;
        self.pending_app_keys = Some(HandshakeKeyUpdate {
            suite,
            client_secret: client_app_secret,
            server_secret: server_app_secret,
        });
        self.phase = HandshakePhase::Connected;
        Ok(())
    }
}

fn maybe_add_padding_ext(
    exts: &mut Vec<(u16, Vec<u8>)>,
    random: &[u8; 32],
    session_id: &[u8],
    suites: &[u16],
    is_quic: bool,
) -> Result<()> {
    if is_quic {
        return Ok(());
    }
    let ch_len = 4 + encode_client_hello_body(random, session_id, suites, exts)?.len();
    // RFC 7685: pad ClientHello in [256..=511] up to 512 bytes to avoid F5/middlebox hangs.
    if (256..512).contains(&ch_len) {
        let pad_len = (512 - ch_len).saturating_sub(4);
        exts.push((EXT_PADDING, vec![0u8; pad_len]));
    }
    Ok(())
}

fn decompress_certificate_body(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() < 8 {
        bail!("CompressedCertificate message too short");
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let uncomp_len = ((body[2] as usize) << 16) | ((body[3] as usize) << 8) | (body[4] as usize);
    let comp_len = ((body[5] as usize) << 16) | ((body[6] as usize) << 8) | (body[7] as usize);
    if 8 + comp_len != body.len() {
        bail!("CompressedCertificate length mismatch");
    }
    if uncomp_len == 0 || uncomp_len > MAX_DECOMPRESSED_CERT_LEN {
        bail!("CompressedCertificate uncompressed_length {uncomp_len} out of bounds");
    }
    let comp_data = &body[8..8 + comp_len];
    let mut out = Vec::with_capacity(uncomp_len);
    match alg {
        1 => {
            // zlib (RFC 1950)
            let mut dec = flate2::read::ZlibDecoder::new(comp_data);
            dec.by_ref()
                .take((uncomp_len + 1) as u64)
                .read_to_end(&mut out)
                .context("zlib CompressedCertificate decompression failed")?;
        }
        2 => {
            // brotli (RFC 7932)
            let mut dec = brotli_decompressor::Decompressor::new(comp_data, 4096);
            dec.by_ref()
                .take((uncomp_len + 1) as u64)
                .read_to_end(&mut out)
                .context("brotli CompressedCertificate decompression failed")?;
        }
        other => bail!("unsupported CompressedCertificate algorithm {other}"),
    }
    if out.len() != uncomp_len {
        bail!(
            "CompressedCertificate decompressed size mismatch (expected {uncomp_len}, got {})",
            out.len()
        );
    }
    Ok(out)
}

// ---- TCP/TLS UtlsStream<S> ----

async fn write_tls_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    content_type: u8,
    legacy_ver: u16,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_TLS_PLAINTEXT {
        bail!(
            "TLS plaintext record exceeds maximum length ({})",
            payload.len()
        );
    }
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.extend_from_slice(&legacy_ver.to_be_bytes());
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    stream.write_all(&rec).await?;
    Ok(())
}

async fn read_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .context("unexpected EOF reading TLS record header")?;
    let rtype = hdr[0];
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let max_len = if rtype == 0x17 {
        MAX_TLS_RECORD_LEN
    } else {
        // RFC 8446 §5.1: plaintext handshake/alert/CCS records MUST NOT exceed 2^14 bytes.
        MAX_TLS_PLAINTEXT
    };
    if rlen > max_len {
        bail!("TLS record exceeds maximum length ({rlen} > {max_len})");
    }
    let mut body = vec![0u8; rlen];
    stream
        .read_exact(&mut body)
        .await
        .context("unexpected EOF reading TLS record body")?;
    Ok((hdr, body))
}

fn encrypt_tls13_record_into(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    inner_type: u8,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if plaintext.len() > MAX_TLS_PLAINTEXT {
        bail!(
            "TLS 1.3 plaintext record exceeds maximum length ({} > {MAX_TLS_PLAINTEXT})",
            plaintext.len()
        );
    }
    let next_seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS 1.3 write seq overflow"))?;
    let ct_len = plaintext.len() + 1 + AEAD_TAG_LEN;
    let hdr = [
        0x17u8, // application_data
        0x03,
        0x03,
        ((ct_len >> 8) & 0xff) as u8,
        (ct_len & 0xff) as u8,
    ];
    let start = out.len();
    out.reserve(5 + ct_len);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(plaintext);
    out.push(inner_type);
    let nonce = tls13_record_nonce(iv, *seq);
    match cipher.seal_in_place_detached(&nonce, &hdr, &mut out[start + 5..]) {
        Ok(tag) => {
            out.extend_from_slice(&tag);
            *seq = next_seq;
            Ok(())
        }
        Err(e) => {
            out[start..].fill(0);
            out.truncate(start);
            Err(e)
        }
    }
}

fn encrypt_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    inner_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut rec = Vec::with_capacity(5 + plaintext.len() + 1 + AEAD_TAG_LEN);
    encrypt_tls13_record_into(cipher, iv, seq, inner_type, plaintext, &mut rec)?;
    Ok(rec)
}

fn decrypt_tls13_record_slice<'a>(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    body: &'a mut [u8],
) -> Result<(u8, &'a [u8])> {
    // RFC 8446 §5.2: TLSCiphertext legacy_record_version MUST be 0x0303 and authenticated as wire AAD.
    if hdr[0] != 0x17 || hdr[1..3] != [0x03, 0x03] {
        bail!(
            "invalid TLS 1.3 ciphertext record header {:02x} {:02x}{:02x}",
            hdr[0],
            hdr[1],
            hdr[2]
        );
    }
    if body.len() < AEAD_TAG_LEN + 1 {
        bail!("encrypted TLS 1.3 record too short");
    }
    let split = body.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&body[split..]);
    let nonce = tls13_record_nonce(iv, *seq);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS 1.3 read seq overflow"))?;
    let ct = &mut body[..split];
    cipher.open_in_place_detached(&nonce, hdr, ct, &tag)?;
    // Strip RFC 8446 §5.4 trailing zero padding to locate inner content type
    let mut end = ct.len();
    while end > 0 && ct[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        bail!("empty TLS 1.3 inner plaintext");
    }
    let inner_type = ct[end - 1];
    let plain = &ct[..end - 1];
    // RFC 8446 §5.4: unpadded inner plaintext MUST NOT exceed 2^14 bytes.
    if plain.len() > MAX_TLS_PLAINTEXT {
        bail!(
            "TLS 1.3 inner plaintext exceeds maximum length ({})",
            plain.len()
        );
    }
    Ok((inner_type, plain))
}

fn decrypt_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    body: &mut Vec<u8>,
) -> Result<u8> {
    let (inner_type, plain_len) = {
        let (t, plain) = decrypt_tls13_record_slice(cipher, iv, seq, hdr, body)?;
        (t, plain.len())
    };
    body.truncate(plain_len);
    Ok(inner_type)
}

/// Performs a full TLS 1.3 handshake over any async TCP/transport stream using native `uTLS`,
/// optional real `ECH` (RFC 9849), Post-Quantum `X25519MLKEM768`, and optional ClientHello record
/// fragmentation.
pub async fn connect_utls<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: UtlsClientConfig,
) -> Result<UtlsStream<S>> {
    let record_fragment = cfg.record_fragment;
    let mut engine = UtlsTls13Engine::new(cfg, false, None)?;

    // Send initial ClientHello (with optional ClientHello record fragmentation)
    let ch1 = engine.take_handshake_out();
    if record_fragment {
        let mut frag = FragmentedTlsStream::new(&mut stream);
        for chunk in ch1.chunks(MAX_TLS_PLAINTEXT) {
            write_tls_record(&mut frag, 0x16, 0x0301, chunk).await?;
        }
        frag.flush().await?;
    } else {
        for chunk in ch1.chunks(MAX_TLS_PLAINTEXT) {
            write_tls_record(&mut stream, 0x16, 0x0301, chunk).await?;
        }
        stream.flush().await?;
    }

    let mut read_cipher: Option<(AeadCipher, [u8; AEAD_NONCE_LEN], u64)> = None;
    let mut write_cipher: Option<(AeadCipher, [u8; AEAD_NONCE_LEN], u64)> = None;
    let mut hs_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut sent_ccs = false;

    while !engine.is_connected() {
        let (hdr, mut body) = read_tls_record(&mut stream).await?;
        let rtype = hdr[0];
        let inner_type = match rtype {
            0x14 => {
                // ChangeCipherSpec compatibility middlebox record (RFC 8446 §D.4):
                // must have exact body [0x01] and must not split a fragmented handshake message.
                if !hs_buf.is_empty() || body != [0x01] {
                    bail!("invalid TLS 1.3 ChangeCipherSpec record during handshake");
                }
                continue;
            }
            0x15 => {
                let desc = body.get(1).copied().unwrap_or(0);
                bail!("TLS alert from server during handshake (desc={desc})");
            }
            0x16 => {
                if read_cipher.is_some() {
                    bail!("unexpected plaintext handshake record after encryption enabled");
                }
                0x16
            }
            0x17 => {
                let Some((ref cip, ref iv, ref mut seq)) = read_cipher else {
                    bail!("unexpected application_data before ServerHello");
                };
                // RFC 8446 §5.2: authenticate the exact 5-byte received wire record header as AAD.
                let inner = decrypt_tls13_record(cip, iv, seq, &hdr, &mut body)?;
                if inner == 0x15 {
                    let desc = body.get(1).copied().unwrap_or(0);
                    bail!("encrypted TLS alert during handshake (desc={desc})");
                }
                inner
            }
            other => bail!("unexpected TLS record type {other:#04x} during handshake"),
        };

        if inner_type != 0x16 {
            bail!("unexpected TLS inner record type {inner_type:#04x} during handshake");
        }
        if body.is_empty() {
            bail!("empty TLS 1.3 handshake record fragment");
        }
        if hs_buf.len() + body.len() > MAX_HANDSHAKE_BUF {
            bail!("TLS handshake buffer exceeded limit");
        }
        hs_buf.extend_from_slice(&body);

        // Drain complete handshake messages
        while hs_buf.len() >= 4 {
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if 4 + msg_len > MAX_HANDSHAKE_BUF {
                bail!("TLS handshake message exceeds maximum size");
            }
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
            engine.process_handshake_message(&msg)?;

            // Check if HRR emitted a second ClientHello (still plaintext!)
            if let Some(hs_keys) = engine.take_handshake_keys() {
                if !hs_buf.is_empty() {
                    bail!("trailing plaintext bytes after ServerHello");
                }
                let (c_cip, c_iv) = derive_traffic_keys(hs_keys.suite, &hs_keys.client_secret)?;
                let (s_cip, s_iv) = derive_traffic_keys(hs_keys.suite, &hs_keys.server_secret)?;
                write_cipher = Some((c_cip, c_iv, 0));
                read_cipher = Some((s_cip, s_iv, 0));
            } else if !engine.is_connected() {
                let ch2 = engine.take_handshake_out();
                if !ch2.is_empty() {
                    if !hs_buf.is_empty() {
                        bail!("trailing plaintext bytes after HelloRetryRequest");
                    }
                    if !sent_ccs {
                        write_tls_record(&mut stream, 0x14, 0x0303, &[0x01]).await?;
                        sent_ccs = true;
                    }
                    for chunk in ch2.chunks(MAX_TLS_PLAINTEXT) {
                        write_tls_record(&mut stream, 0x16, 0x0303, chunk).await?;
                    }
                    stream.flush().await?;
                }
            }

            // If handshake reached Connected, flush client CCS + encrypted (EE/Certificate/CV/Finished)
            if engine.is_connected() {
                if !hs_buf.is_empty() {
                    bail!("trailing bytes in handshake buffer after server Finished");
                }
                if !sent_ccs {
                    write_tls_record(&mut stream, 0x14, 0x0303, &[0x01]).await?;
                    sent_ccs = true;
                }
                let client_flight = engine.take_handshake_out();
                let Some((ref c_cip, ref c_iv, ref mut c_seq)) = write_cipher else {
                    bail!("missing handshake write cipher");
                };
                // RFC 8449 §4: honor server's negotiated `record_size_limit` immediately for client flight.
                let chunk_limit = engine.max_write_plaintext().max(1);
                for chunk in client_flight.chunks(chunk_limit) {
                    let rec = encrypt_tls13_record(c_cip, c_iv, c_seq, 0x16, chunk)?;
                    stream.write_all(&rec).await?;
                }
                stream.flush().await?;
                break;
            }
        }
    }

    let app_keys = engine
        .take_application_keys()
        .ok_or_else(|| anyhow::anyhow!("missing 1-RTT application keys"))?;
    let suite = app_keys.suite;
    let (w_cip, w_iv) = derive_traffic_keys(suite, &app_keys.client_secret)?;
    let (r_cip, r_iv) = derive_traffic_keys(suite, &app_keys.server_secret)?;
    let max_write_plaintext = engine.max_write_plaintext();
    let info = engine
        .connection_info()
        .ok_or_else(|| anyhow::anyhow!("missing UtlsConnectionInfo"))?;

    Ok(UtlsStream {
        inner: stream,
        suite,
        info,
        max_write_plaintext,
        read_cipher: r_cip,
        read_iv: r_iv,
        read_seq: 0,
        server_app_secret: app_keys.server_secret,
        write_cipher: w_cip,
        write_iv: w_iv,
        write_seq: 0,
        client_app_secret: app_keys.client_secret,
        raw_read_buf: Vec::with_capacity(MAX_TLS_RECORD_LEN + 5 + 16_384),
        raw_read_pos: 0,
        post_hs_buf: Vec::new(),
        plain_read_buf: Vec::new(),
        plain_read_pos: 0,
        read_eof: false,
        pending_err: None,
        write_buf: Vec::new(),
        write_pos: 0,
        pending_key_updates: 0,
        writer_parked: false,
    })
}

const MAX_POST_HS_BUF: usize = 64 * 1024;
const MAX_PENDING_KEY_UPDATES: u8 = 16;
/// RFC 8446 §5.5: rotate AES-GCM write key proactively well before the 2^24.5-record confidentiality limit.
const AES_GCM_KEY_UPDATE_SEQ: u64 = 1 << 23;

/// Async TLS 1.3 stream established via native `uTLS` / `ECH` / `X25519MLKEM768`, supporting
/// TLS 1.3 `KeyUpdate` and `NewSessionTicket` transparently on the data plane.
pub struct UtlsStream<S> {
    inner: S,
    suite: Tls13CipherSuite,
    info: UtlsConnectionInfo,
    max_write_plaintext: usize,
    read_cipher: AeadCipher,
    read_iv: [u8; AEAD_NONCE_LEN],
    read_seq: u64,
    server_app_secret: Vec<u8>,
    write_cipher: AeadCipher,
    write_iv: [u8; AEAD_NONCE_LEN],
    write_seq: u64,
    client_app_secret: Vec<u8>,
    raw_read_buf: Vec<u8>,
    raw_read_pos: usize,
    post_hs_buf: Vec<u8>,
    plain_read_buf: Vec<u8>,
    plain_read_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_key_updates: u8,
    /// True while `AsyncWrite::poll_write`/`poll_flush` is parked in `Poll::Pending` on `inner`,
    /// so `poll_read` KeyUpdate(0) best-effort flush never steals the writer's epoll waker.
    writer_parked: bool,
}

impl<S> UtlsStream<S> {
    pub fn info(&self) -> &UtlsConnectionInfo {
        &self.info
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn compact_raw_read(&mut self) {
        if self.raw_read_pos > 0 {
            if self.raw_read_pos >= self.raw_read_buf.len() {
                self.raw_read_buf.clear();
            } else {
                self.raw_read_buf.drain(..self.raw_read_pos);
            }
            self.raw_read_pos = 0;
        }
    }

    fn enqueue_client_key_update(&mut self) -> io::Result<()> {
        let ku = [0x18, 0x00, 0x00, 0x01, 0x00];
        encrypt_tls13_record_into(
            &self.write_cipher,
            &self.write_iv,
            &mut self.write_seq,
            0x16,
            &ku,
            &mut self.write_buf,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        let next_c = tls13_hkdf_expand_label(
            self.suite,
            &self.client_app_secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        let (new_wcip, new_wiv) = derive_traffic_keys(self.suite, &next_c)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.write_cipher = new_wcip;
        self.write_iv = new_wiv;
        self.write_seq = 0;
        self.client_app_secret = next_c;
        Ok(())
    }

    fn handle_post_handshake_msg(&mut self, data: &[u8]) -> io::Result<()> {
        if self.post_hs_buf.len().saturating_add(data.len()) > MAX_POST_HS_BUF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "post-handshake TLS buffer overflow",
            ));
        }
        self.post_hs_buf.extend_from_slice(data);
        while self.post_hs_buf.len() >= 4 {
            let hs_type = self.post_hs_buf[0];
            let hs_len = ((self.post_hs_buf[1] as usize) << 16)
                | ((self.post_hs_buf[2] as usize) << 8)
                | (self.post_hs_buf[3] as usize);
            if 4 + hs_len > MAX_POST_HS_BUF {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "post-handshake TLS message exceeds limit",
                ));
            }
            if self.post_hs_buf.len() < 4 + hs_len {
                break;
            }
            let msg: Vec<u8> = self.post_hs_buf.drain(..4 + hs_len).collect();
            let body = &msg[4..];
            match hs_type {
                0x04 => {
                    // NewSessionTicket — safely ignored
                }
                0x18 => {
                    // RFC 8446 §4.6.3: KeyUpdate body must be exactly 1 byte in {0, 1}.
                    if body.len() != 1 || body[0] > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid TLS 1.3 KeyUpdate payload",
                        ));
                    }
                    // RFC 8446 §5.1: KeyUpdate MUST NOT share a record with trailing handshake bytes.
                    if !self.post_hs_buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "trailing handshake bytes after TLS 1.3 KeyUpdate in same record",
                        ));
                    }
                    let next_s = tls13_hkdf_expand_label(
                        self.suite,
                        &self.server_app_secret,
                        b"traffic upd",
                        &[],
                        self.suite.hash_len(),
                    )
                    .map_err(|e| io::Error::other(e.to_string()))?;
                    let (new_cip, new_iv) = derive_traffic_keys(self.suite, &next_s)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    self.read_cipher = new_cip;
                    self.read_iv = new_iv;
                    self.read_seq = 0;
                    self.server_app_secret = next_s;

                    if body[0] == 1 {
                        if self.pending_key_updates >= MAX_PENDING_KEY_UPDATES
                            || self.write_buf.len().saturating_sub(self.write_pos)
                                >= MAX_TLS_RECORD_LEN * 2
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "excessive unacknowledged peer KeyUpdate requests",
                            ));
                        }
                        self.pending_key_updates += 1;
                        self.enqueue_client_key_update()?;
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected post-handshake TLS message type {other:#04x}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> UtlsStream<S> {
    fn try_flush_pending_key_update(&mut self, cx: &mut TaskContext<'_>) {
        while !self.writer_parked
            && self.pending_key_updates > 0
            && self.write_pos < self.write_buf.len()
        {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => self.write_pos += n,
                _ => break,
            }
        }
        if self.write_pos >= self.write_buf.len() && !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
            self.pending_key_updates = 0;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for UtlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.try_flush_pending_key_update(cx);
        if this.plain_read_pos < this.plain_read_buf.len() {
            let avail = &this.plain_read_buf[this.plain_read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_read_pos += n;
            if this.plain_read_pos == this.plain_read_buf.len() {
                this.plain_read_buf.clear();
                this.plain_read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let start_filled = buf.filled().len();
        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err = $err;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        loop {
            // Process complete TLS 1.3 records already buffered in `raw_read_buf` in-place
            let avail_len = this.raw_read_buf.len() - this.raw_read_pos;
            if avail_len >= 5 {
                let slice = &this.raw_read_buf[this.raw_read_pos..];
                let rtype = slice[0];
                let rlen = u16::from_be_bytes([slice[3], slice[4]]) as usize;
                if rlen > MAX_TLS_RECORD_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record too large",
                    ));
                }
                if avail_len >= 5 + rlen {
                    let rec_start = this.raw_read_pos;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&this.raw_read_buf[rec_start..rec_start + 5]);
                    this.raw_read_pos += 5 + rlen;
                    let reset_raw = this.raw_read_pos == this.raw_read_buf.len();

                    match rtype {
                        0x17 => {
                            let body_slice =
                                &mut this.raw_read_buf[rec_start + 5..rec_start + 5 + rlen];
                            let (inner, plain) = match decrypt_tls13_record_slice(
                                &this.read_cipher,
                                &this.read_iv,
                                &mut this.read_seq,
                                &hdr,
                                body_slice,
                            ) {
                                Ok(v) => v,
                                Err(e) => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    ));
                                }
                            };
                            match inner {
                                0x17 => {
                                    // RFC 8446 §5.1: handshake messages MUST NOT be interleaved
                                    // with application_data records.
                                    if !this.post_hs_buf.is_empty() {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "application_data interleaved with fragmented post-handshake message",
                                        ));
                                    }
                                    if plain.is_empty() {
                                        if reset_raw {
                                            this.raw_read_buf.clear();
                                            this.raw_read_pos = 0;
                                        }
                                        continue;
                                    }
                                    let n = plain.len().min(buf.remaining());
                                    buf.put_slice(&plain[..n]);
                                    if n < plain.len() {
                                        this.plain_read_buf.extend_from_slice(&plain[n..]);
                                        this.plain_read_pos = 0;
                                    }
                                    if reset_raw {
                                        this.raw_read_buf.clear();
                                        this.raw_read_pos = 0;
                                    }
                                    // Batch-drain additional complete records already buffered
                                    // without blocking on another socket read.
                                    if buf.remaining() > 0 {
                                        let rem = this.raw_read_buf.len() - this.raw_read_pos;
                                        if rem >= 5 {
                                            let next_len = u16::from_be_bytes([
                                                this.raw_read_buf[this.raw_read_pos + 3],
                                                this.raw_read_buf[this.raw_read_pos + 4],
                                            ])
                                                as usize;
                                            if rem >= 5 + next_len {
                                                continue;
                                            }
                                        }
                                    }
                                    return Poll::Ready(Ok(()));
                                }
                                0x16 => {
                                    if plain.is_empty() {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "empty post-handshake TLS 1.3 record",
                                        ));
                                    }
                                    let hs_copy = plain.to_vec();
                                    if reset_raw {
                                        this.raw_read_buf.clear();
                                        this.raw_read_pos = 0;
                                    }
                                    if let Err(e) = this.handle_post_handshake_msg(&hs_copy) {
                                        fail_or_defer!(e);
                                    }
                                    // Best-effort flush of any KeyUpdate(0) reply queued by
                                    // server KeyUpdate(1) so download-only streams don't stall
                                    // waiting for an unrelated client write, without stealing
                                    // the write waker when an AsyncWrite call is already parked.
                                    this.try_flush_pending_key_update(cx);
                                    continue;
                                }
                                0x15 => {
                                    if plain.len() != 2 {
                                        fail_or_defer!(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "malformed encrypted TLS 1.3 alert length",
                                        ));
                                    }
                                    let alert_desc = plain[1];
                                    if reset_raw {
                                        this.raw_read_buf.clear();
                                        this.raw_read_pos = 0;
                                    }
                                    if alert_desc == 0 {
                                        if !this.post_hs_buf.is_empty() {
                                            fail_or_defer!(io::Error::new(
                                                io::ErrorKind::UnexpectedEof,
                                                "close_notify received during fragmented post-handshake message",
                                            ));
                                        }
                                        this.read_eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        format!("encrypted TLS alert {alert_desc}"),
                                    ));
                                }
                                other => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "unexpected encrypted TLS inner record type {other:#04x}"
                                        ),
                                    ));
                                }
                            }
                        }
                        // RFC 8446 §5/§6: plaintext CCS (0x14), alerts (0x15), or handshake (0x16)
                        // are strictly forbidden after TLS 1.3 handshake completion.
                        other => {
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "unexpected post-handshake plaintext TLS record type {other:#04x}"
                                ),
                            ));
                        }
                    }
                }
            }

            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }

            // Read directly into `raw_read_buf` spare capacity (>= 16 KiB) so full 16 KiB TLS 1.3
            // records arrive in a single `recv()` without stack zeroing, extra copies, or 64 KiB doubling.
            if this.raw_read_pos > 16_384
                || (this.raw_read_pos > 0 && this.raw_read_pos == this.raw_read_buf.len())
            {
                this.compact_raw_read();
            }
            if this.raw_read_buf.capacity() - this.raw_read_buf.len() < 16_384 {
                this.compact_raw_read();
                this.raw_read_buf.reserve(16_384);
            }
            let old_len = this.raw_read_buf.len();
            let spare = this.raw_read_buf.spare_capacity_mut();
            let read_cap = spare.len().min(32_768);
            let expected_ptr = spare.as_ptr() as *const u8;
            let mut rb = ReadBuf::uninit(&mut spare[..read_cap]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    let n = filled.len();
                    if n == 0 {
                        this.read_eof = true;
                        if this.raw_read_pos < this.raw_read_buf.len()
                            || !this.post_hs_buf.is_empty()
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            this.raw_read_buf.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        this.raw_read_buf.extend_from_slice(&copy);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UtlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        this.writer_parked = false;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => {
                    this.writer_parked = true;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_key_updates = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(
            this.suite,
            Tls13CipherSuite::Aes128GcmSha256 | Tls13CipherSuite::Aes256GcmSha384
        ) && this.write_seq >= AES_GCM_KEY_UPDATE_SEQ
        {
            this.enqueue_client_key_update()?;
        }
        let n = buf.len().min(this.max_write_plaintext);
        encrypt_tls13_record_into(
            &this.write_cipher,
            &this.write_iv,
            &mut this.write_seq,
            0x17,
            &buf[..n],
            &mut this.write_buf,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        // Best-effort immediate flush without losing write progress
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )));
                }
                Poll::Ready(Ok(w)) => this.write_pos += w,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
            this.pending_key_updates = 0;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.writer_parked = false;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => {
                    this.writer_parked = true;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_key_updates = 0;
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                Poll::Pending
            }
            Poll::Ready(res) => Poll::Ready(res),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{
        build_server_cert_verifier, generate_self_signed_p256_cert, parse_ec_p256_private_key,
    };
    use base64::Engine;

    fn extract_ch_extensions(ch_hs: &[u8]) -> Vec<(u16, Vec<u8>)> {
        assert_eq!(ch_hs[0], 0x01);
        let mut pos = 4 + 2 + 32;
        let sid_len = ch_hs[pos] as usize;
        pos += 1 + sid_len;
        let suites_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
        pos += 2 + suites_len;
        let comp_len = ch_hs[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
        pos += 2;
        let end = pos + exts_len;
        let mut out = Vec::new();
        while pos < end {
            let et = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
            let el = u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]) as usize;
            pos += 4;
            out.push((et, ch_hs[pos..pos + el].to_vec()));
            pos += el;
        }
        out
    }

    #[test]
    fn chrome_firefox_safari_client_hello_includes_grease_pq_compress_and_ech() {
        let verifier = build_server_cert_verifier(true, &[], None).unwrap();
        for fp in [
            UtlsFingerprint::Chrome,
            UtlsFingerprint::Firefox,
            UtlsFingerprint::Safari,
            UtlsFingerprint::Edge,
            UtlsFingerprint::Randomized,
        ] {
            let cfg = UtlsClientConfig {
                fingerprint: fp,
                server_name: "example.com".to_string(),
                disable_sni: false,
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                verifier: Arc::clone(&verifier),
                client_cert: None,
                ech_config_list: None,
                pq_enabled: true,
                record_fragment: false,
            };
            let mut eng = UtlsTls13Engine::new(cfg, false, None).unwrap();
            let ch = eng.take_handshake_out();
            let exts = extract_ch_extensions(&ch);
            assert!(exts.iter().any(|(t, _)| *t == EXT_SNI));
            assert!(exts.iter().any(|(t, _)| *t == EXT_COMPRESS_CERTIFICATE));
            assert!(exts.iter().any(|(t, _)| *t == EXT_SUPPORTED_VERSIONS));
            // Verify RFC 8446 §4.2.8 + RFC 8701 §3.1: every key_share group (including GREASE!)
            // MUST appear in `supported_groups` in strictly ascending relative order.
            let sg = &exts
                .iter()
                .find(|(t, _)| *t == EXT_SUPPORTED_GROUPS)
                .unwrap()
                .1;
            let sg_groups: Vec<u16> = sg[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            // Verify X25519MLKEM768 (0x11ec, 1216 bytes) key_share is present!
            let ks = &exts.iter().find(|(t, _)| *t == EXT_KEY_SHARE).unwrap().1;
            let mut p = 2;
            let mut found_pq = false;
            let mut found_x25519 = false;
            let mut prev_sg_idx: Option<usize> = None;
            while p + 4 <= ks.len() {
                let g = u16::from_be_bytes([ks[p], ks[p + 1]]);
                let l = u16::from_be_bytes([ks[p + 2], ks[p + 3]]) as usize;
                p += 4 + l;
                let sg_idx = sg_groups
                    .iter()
                    .position(|&sg_g| sg_g == g)
                    .unwrap_or_else(|| {
                        panic!(
                            "{fp:?} key_share group {g:#06x} missing from supported_groups {sg_groups:04x?}"
                        )
                    });
                if let Some(prev) = prev_sg_idx {
                    assert!(
                        sg_idx > prev,
                        "{fp:?} key_share group {g:#06x} out of supported_groups order"
                    );
                }
                prev_sg_idx = Some(sg_idx);
                if g == GROUP_X25519_MLKEM768 {
                    assert_eq!(l, 1184 + 32);
                    found_pq = true;
                }
                if g == GROUP_X25519 {
                    assert_eq!(l, 32);
                    found_x25519 = true;
                }
            }
            assert!(found_pq, "{fp:?} must offer X25519MLKEM768");
            assert!(found_x25519, "{fp:?} must offer X25519 fallback");
            if fp == UtlsFingerprint::Chrome {
                assert!(
                    GREASE_TABLE.contains(&exts[0].0),
                    "Chrome must lead with GREASE extension"
                );
                assert!(
                    exts.iter().any(|(t, _)| *t == EXT_ECH),
                    "Chrome must emit GREASE ECH extension"
                );
                assert!(
                    exts.iter().any(|(t, _)| *t == EXT_ALPS_NEW),
                    "Chrome with h2 must emit ALPS (0x44cd)"
                );
            }
        }
    }

    #[test]
    fn ech_client_hello_outer_seals_inner_and_recipient_decrypts_cleanly() {
        let sk_r = [0x55u8; 32];
        let pk_r = X25519PublicKey::from(&X25519StaticSecret::from(sk_r)).to_bytes();

        let mut contents = Vec::new();
        contents.push(0x11);
        contents.extend_from_slice(&crate::ech::HPKE_KEM_X25519_SHA256.to_be_bytes());
        contents.extend_from_slice(&32u16.to_be_bytes());
        contents.extend_from_slice(&pk_r);
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&crate::ech::HPKE_KDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&crate::ech::HPKE_AEAD_AES_128_GCM.to_be_bytes());
        contents.push(64);
        let pub_name = b"cloudflare-ech.com";
        contents.push(pub_name.len() as u8);
        contents.extend_from_slice(pub_name);
        contents.extend_from_slice(&0u16.to_be_bytes());

        let mut cfg_raw = Vec::new();
        cfg_raw.extend_from_slice(&crate::ech::ECH_VERSION.to_be_bytes());
        cfg_raw.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        cfg_raw.extend_from_slice(&contents);

        let mut ech_list = Vec::new();
        ech_list.extend_from_slice(&(cfg_raw.len() as u16).to_be_bytes());
        ech_list.extend_from_slice(&cfg_raw);

        let verifier = build_server_cert_verifier(true, &[], None).unwrap();
        let cfg = UtlsClientConfig {
            fingerprint: UtlsFingerprint::Chrome,
            server_name: "secret.internal.example".to_string(),
            disable_sni: false,
            alpn: vec!["h2".to_string()],
            verifier,
            client_cert: None,
            ech_config_list: Some(ech_list),
            pq_enabled: true,
            record_fragment: false,
        };
        let mut eng = UtlsTls13Engine::new(cfg, false, None).unwrap();
        let ch_hs = eng.take_handshake_out();
        let exts = extract_ch_extensions(&ch_hs);

        // Outer SNI MUST be public_name ("cloudflare-ech.com"), NEVER inner secret SNI!
        let outer_sni = &exts.iter().find(|(t, _)| *t == EXT_SNI).unwrap().1;
        assert!(
            std::str::from_utf8(&outer_sni[5..]).unwrap() == "cloudflare-ech.com",
            "outer ClientHello SNI must be public_name"
        );
        assert!(
            !ch_hs
                .windows(b"secret.internal.example".len())
                .any(|w| w == b"secret.internal.example"),
            "inner secret SNI must never appear in plaintext on wire!"
        );

        // Recipient decrypts ECH outer payload using exact ClientHelloOuterAAD
        let ech_body = &exts.iter().find(|(t, _)| *t == EXT_ECH).unwrap().1;
        assert_eq!(ech_body[0], 0x00); // outer
        assert_eq!(ech_body[5], 0x11); // config_id
        let enc_len = u16::from_be_bytes([ech_body[6], ech_body[7]]) as usize;
        assert_eq!(enc_len, 32);
        let enc: [u8; 32] = ech_body[8..40].try_into().unwrap();
        let ct_len = u16::from_be_bytes([ech_body[40], ech_body[41]]) as usize;
        let ct = &ech_body[42..42 + ct_len];

        // Zero payload inside ClientHelloOuter body to reconstruct ClientHelloOuterAAD
        let mut aad = ch_hs[4..].to_vec();
        let ct_pos = aad
            .windows(ct.len())
            .position(|w| w == ct)
            .expect("ciphertext present in outer CH");
        aad[ct_pos..ct_pos + ct.len()].fill(0);

        let mut info = Vec::new();
        info.extend_from_slice(b"tls ech\0");
        info.extend_from_slice(&cfg_raw);
        let mut recipient = crate::ech::hpke_setup_base_recipient(
            &enc,
            &sk_r,
            crate::ech::HPKE_AEAD_AES_128_GCM,
            &info,
        )
        .unwrap();
        let inner_plain = recipient.open(&aad, ct).unwrap();
        // Decrypted EncodedClientHelloInner contains secret SNI and 0-length session_id!
        assert_eq!(inner_plain[34], 0);
        assert!(
            inner_plain
                .windows(b"secret.internal.example".len())
                .any(|w| w == b"secret.internal.example"),
            "decrypted inner ClientHello must contain the real inner SNI"
        );
    }

    #[tokio::test]
    async fn utls_full_tls13_handshake_with_real_rustls_server_and_pq() {
        use rustls::ServerConfig;
        use rustls::pki_types::PrivateKeyDer;
        use tokio_rustls::TlsAcceptor;

        // Generate self-signed P-256 server cert & PKCS#8 key
        let mut scalar = [0u8; 32];
        scalar[31] = 11;
        let raw_b64 = base64::engine::general_purpose::STANDARD.encode(scalar);
        let sk = parse_ec_p256_private_key(&raw_b64).unwrap();
        let cert = generate_self_signed_p256_cert(&sk).unwrap();
        // Build PKCS#8 DER for rustls ServerConfig
        let sec1 = {
            let mut v = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&scalar);
            v.extend_from_slice(&[
                0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ]);
            v
        };
        let key_der = PrivateKeyDer::Sec1(sec1.into());

        let provider = crate::tls::crypto_provider();
        let mut srv_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let (client_io, server_io) = tokio::io::duplex(65_536);
        let srv_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            let mut buf = [0u8; 32];
            let n = tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping-utls-pq");
            tls.write_all(b"pong-utls-pq").await.unwrap();
            tls.flush().await.unwrap();
        });

        let verifier = build_server_cert_verifier(true, &[], None).unwrap();
        let utls_cfg = UtlsClientConfig {
            fingerprint: UtlsFingerprint::Chrome,
            server_name: "test.local".to_string(),
            disable_sni: false,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verifier,
            client_cert: None,
            ech_config_list: None,
            pq_enabled: true,
            record_fragment: true,
        };
        let mut cli = connect_utls(client_io, utls_cfg).await.unwrap();
        assert_eq!(cli.info().alpn.as_deref(), Some(&b"h2"[..]));
        // Under aws-lc, rustls ServerConfig supports X25519MLKEM768 and must negotiate 0x11ec!
        #[cfg(feature = "aws-lc")]
        assert_eq!(
            cli.info().key_exchange_group,
            GROUP_X25519_MLKEM768,
            "Chrome uTLS client must negotiate X25519MLKEM768 with PQ-capable rustls server"
        );
        cli.write_all(b"ping-utls-pq").await.unwrap();
        cli.flush().await.unwrap();
        let mut reply = [0u8; 32];
        let n = cli.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"pong-utls-pq");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn utls_stream_post_handshake_fragmentation_key_update_dos_and_plaintext_alert_rejected()
    {
        let suite = Tls13CipherSuite::Aes128GcmSha256;
        let s_secret = vec![0x11u8; 32];
        let c_secret = vec![0x22u8; 32];
        let (r_cip, r_iv) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (w_cip, w_iv) = derive_traffic_keys(suite, &c_secret).unwrap();

        let (cli_io, mut srv_io) = tokio::io::duplex(4096);
        let mut stream = UtlsStream {
            inner: cli_io,
            suite,
            info: UtlsConnectionInfo {
                cipher_suite: suite,
                key_exchange_group: GROUP_X25519,
                alpn: Some(b"h2".to_vec()),
                ech_accepted: false,
                cert_count: 1,
                peer_certificates: Vec::new(),
                quic_transport_params: None,
            },
            max_write_plaintext: 1024,
            read_cipher: r_cip,
            read_iv: r_iv,
            read_seq: 0,
            server_app_secret: s_secret.clone(),
            write_cipher: w_cip,
            write_iv: w_iv,
            write_seq: 0,
            client_app_secret: c_secret,
            raw_read_buf: Vec::new(),
            raw_read_pos: 0,
            post_hs_buf: Vec::new(),
            plain_read_buf: Vec::new(),
            plain_read_pos: 0,
            read_eof: false,
            pending_err: None,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_key_updates: 0,
            writer_parked: false,
        };

        // 1. Fragmented NewSessionTicket (0x04) across two post-handshake records reassembles cleanly,
        //    followed by KeyUpdate(1) + invalid KeyUpdate(2) rejection + DoS cap.
        stream
            .handle_post_handshake_msg(&[0x04, 0x00, 0x00, 0x04, 0xaa, 0xbb])
            .unwrap();
        assert_eq!(stream.post_hs_buf.len(), 6);
        stream.handle_post_handshake_msg(&[0xcc, 0xdd]).unwrap();
        assert!(stream.post_hs_buf.is_empty());

        // Trailing bytes after KeyUpdate in same record MUST be rejected (RFC 8446 §5.1)
        assert!(
            stream
                .handle_post_handshake_msg(&[0x18, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00])
                .is_err()
        );
        stream.post_hs_buf.clear();

        // Invalid KeyUpdate value (2) MUST be rejected (RFC 8446 §4.6.3)
        assert!(
            stream
                .handle_post_handshake_msg(&[0x18, 0x00, 0x00, 0x01, 0x02])
                .is_err()
        );

        // Flooding > MAX_PENDING_KEY_UPDATES KeyUpdate(1) requests MUST be rejected (OOM DoS guard)
        for _ in 0..MAX_PENDING_KEY_UPDATES {
            stream
                .handle_post_handshake_msg(&[0x18, 0x00, 0x00, 0x01, 0x01])
                .unwrap();
        }
        assert!(
            stream
                .handle_post_handshake_msg(&[0x18, 0x00, 0x00, 0x01, 0x01])
                .is_err()
        );

        // 2. Unauthenticated plaintext close_notify (0x15) MUST be rejected, NOT clean EOF!
        srv_io
            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
            .await
            .unwrap();
        let mut out = [0u8; 16];
        let err = stream.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 3. Truncated record at underlying EOF MUST return UnexpectedEof, NOT clean EOF!
        let (cli2, mut srv2) = tokio::io::duplex(256);
        let (r2, riv2) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (w2, wiv2) = derive_traffic_keys(suite, &s_secret).unwrap();
        let mut s2 = UtlsStream {
            inner: cli2,
            suite,
            info: stream.info.clone(),
            max_write_plaintext: 1024,
            read_cipher: r2,
            read_iv: riv2,
            read_seq: 0,
            server_app_secret: s_secret.clone(),
            write_cipher: w2,
            write_iv: wiv2,
            write_seq: 0,
            client_app_secret: s_secret,
            raw_read_buf: Vec::new(),
            raw_read_pos: 0,
            post_hs_buf: Vec::new(),
            plain_read_buf: Vec::new(),
            plain_read_pos: 0,
            read_eof: false,
            pending_err: None,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_key_updates: 0,
            writer_parked: false,
        };
        srv2.write_all(&[0x17, 0x03, 0x03, 0x00, 0x20, 0xde, 0xad])
            .await
            .unwrap();
        drop(srv2);
        let err2 = s2.read(&mut out).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn browser_cipher_suites_chacha20_priority_for_non_hw_aes_targets() {
        for fp in [
            UtlsFingerprint::Chrome,
            UtlsFingerprint::Firefox,
            UtlsFingerprint::Safari,
        ] {
            let cc_tcp = browser_cipher_suites_for(fp, Some(0x2a2a), false, true);
            assert_eq!(&cc_tcp[..4], &[0x2a2a, 0x1303, 0x1301, 0x1302]);
            assert_eq!(&cc_tcp[4..6], &[0xcca9, 0xcca8]);

            let cc_quic = browser_cipher_suites_for(fp, None, true, true);
            assert_eq!(cc_quic, vec![0x1303, 0x1301, 0x1302]);

            let cc_inner = inner_tls13_suites_for(fp, true);
            assert_eq!(cc_inner, vec![0x1303, 0x1301, 0x1302]);
        }

        // HW-AES mode preserves standard Chrome/Firefox ordering
        let chrome_aes =
            browser_cipher_suites_for(UtlsFingerprint::Chrome, Some(0x2a2a), false, false);
        assert_eq!(&chrome_aes[..4], &[0x2a2a, 0x1301, 0x1302, 0x1303]);
        let ff_aes = browser_cipher_suites_for(UtlsFingerprint::Firefox, None, false, false);
        assert_eq!(&ff_aes[..3], &[0x1301, 0x1303, 0x1302]);
    }

    #[tokio::test]
    async fn utls_stream_batch_read_preserves_plaintext_before_deferred_error() {
        let suite = Tls13CipherSuite::ChaCha20Poly1305Sha256;
        let s_secret = vec![0x77u8; 32];
        let (r_cip, r_iv) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (w_cip, w_iv) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (srv_w_cip, srv_w_iv) = derive_traffic_keys(suite, &s_secret).unwrap();
        let mut srv_seq = 0u64;

        let (cli_io, mut srv_io) = tokio::io::duplex(4096);
        let mut stream = UtlsStream {
            inner: cli_io,
            suite,
            info: UtlsConnectionInfo {
                cipher_suite: suite,
                key_exchange_group: GROUP_X25519,
                alpn: None,
                ech_accepted: false,
                cert_count: 1,
                peer_certificates: Vec::new(),
                quic_transport_params: None,
            },
            max_write_plaintext: 1024,
            read_cipher: r_cip,
            read_iv: r_iv,
            read_seq: 0,
            server_app_secret: s_secret.clone(),
            write_cipher: w_cip,
            write_iv: w_iv,
            write_seq: 0,
            client_app_secret: s_secret,
            raw_read_buf: Vec::with_capacity(32 * 1024),
            raw_read_pos: 0,
            post_hs_buf: Vec::new(),
            plain_read_buf: Vec::new(),
            plain_read_pos: 0,
            read_eof: false,
            pending_err: None,
            write_buf: Vec::new(),
            write_pos: 0,
            pending_key_updates: 0,
            writer_parked: false,
        };

        // Coalesce two valid encrypted records followed by an encrypted fatal alert in one write.
        let mut wire = Vec::new();
        encrypt_tls13_record_into(
            &srv_w_cip,
            &srv_w_iv,
            &mut srv_seq,
            0x17,
            b"hello ",
            &mut wire,
        )
        .unwrap();
        encrypt_tls13_record_into(
            &srv_w_cip,
            &srv_w_iv,
            &mut srv_seq,
            0x17,
            b"world!",
            &mut wire,
        )
        .unwrap();
        encrypt_tls13_record_into(
            &srv_w_cip,
            &srv_w_iv,
            &mut srv_seq,
            0x15,
            &[0x02, 40],
            &mut wire,
        )
        .unwrap();
        srv_io.write_all(&wire).await.unwrap();

        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello world!");

        // Deferred alert surfaces on the very next read.
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn encrypt_tls13_record_into_leaves_out_unchanged_on_overflow_or_oversize() {
        let suite = Tls13CipherSuite::ChaCha20Poly1305Sha256;
        let (cip, iv) = derive_traffic_keys(suite, &[0x55u8; 32]).unwrap();
        let mut out = b"existing-prefix".to_vec();

        // Sequence overflow must fail BEFORE appending any plaintext or header bytes
        let mut seq = u64::MAX;
        assert!(encrypt_tls13_record_into(&cip, &iv, &mut seq, 0x17, b"secret", &mut out).is_err());
        assert_eq!(out, b"existing-prefix");
        assert_eq!(seq, u64::MAX);

        // Plaintext > MAX_TLS_PLAINTEXT must fail BEFORE mutating out or seq
        let mut seq2 = 0u64;
        let huge = vec![0x42u8; MAX_TLS_PLAINTEXT + 1];
        assert!(encrypt_tls13_record_into(&cip, &iv, &mut seq2, 0x17, &huge, &mut out).is_err());
        assert_eq!(out, b"existing-prefix");
        assert_eq!(seq2, 0);
    }
}
