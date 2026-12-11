use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, DecapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, tls13_record_nonce};
use crate::random_bytes;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

const MAX_TLS_PLAINTEXT: usize = 16_384;
const MAX_TLS_RECORD_LEN: usize = MAX_TLS_PLAINTEXT + 256;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fingerprint {
    Chrome,
    Firefox,
}

impl Fingerprint {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "firefox" => Self::Firefox,
            _ => Self::Chrome,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub fingerprint: Fingerprint,
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_u16(v: u16) -> Result<Self> {
        match v {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite: {other:#06x}"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    fn make_cipher(self, key: &[u8]) -> Result<AeadCipher> {
        match self {
            Self::Aes128GcmSha256 => {
                let k: [u8; 16] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad aes128 key"))?;
                Ok(AeadCipher::new_aes128_gcm(&k))
            }
            Self::Aes256GcmSha384 => {
                let k: [u8; 32] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad aes256 key"))?;
                Ok(AeadCipher::new_aes256_gcm(&k))
            }
            Self::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad chacha key"))?;
                Ok(AeadCipher::new_chacha20_poly1305(&k))
            }
        }
    }
}

struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
}

impl Transcript {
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

    fn hash(&self, suite: Tls13Suite) -> Vec<u8> {
        if suite.is_sha384() {
            self.sha384.clone().finalize().to_vec()
        } else {
            self.sha256.clone().finalize().to_vec()
        }
    }
}

fn empty_hash(suite: Tls13Suite) -> Vec<u8> {
    if suite.is_sha384() {
        Sha384::digest([]).to_vec()
    } else {
        Sha256::digest([]).to_vec()
    }
}

fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.to_vec()
    }
}

fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    if suite.is_sha384() {
        let hk =
            Hkdf::<Sha384>::from_prk(secret).map_err(|_| anyhow::anyhow!("invalid sha384 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("hkdf-sha384 expand failed"))?;
    } else {
        let hk =
            Hkdf::<Sha256>::from_prk(secret).map_err(|_| anyhow::anyhow!("invalid sha256 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow::anyhow!("hkdf-sha256 expand failed"))?;
    }
    Ok(out)
}

fn derive_secret(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn tls_hmac(suite: Tls13Suite, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("hmac-sha384 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("hmac-sha256 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

fn derive_traffic_keys(
    suite: Tls13Suite,
    traffic_secret: &[u8],
) -> Result<(AeadCipher, [u8; AEAD_NONCE_LEN])> {
    let key = hkdf_expand_label(suite, traffic_secret, b"key", &[], suite.key_len())?;
    let iv_vec = hkdf_expand_label(suite, traffic_secret, b"iv", &[], AEAD_NONCE_LEN)?;
    let mut iv = [0u8; AEAD_NONCE_LEN];
    iv.copy_from_slice(&iv_vec);
    let cipher = suite.make_cipher(&key)?;
    Ok((cipher, iv))
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, body: &[u8]) -> Result<()> {
    let len = u16::try_from(body.len())
        .map_err(|_| anyhow::anyhow!("TLS extension {ext_type:#06x} exceeds u16 length"))?;
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    Ok(())
}

struct ClientHelloOut {
    record: Vec<u8>,
    ephemeral_secret: StaticSecret,
    pq_x25519_secret: StaticSecret,
    pq_mlkem_dk: Box<DecapsulationKey<MlKem768Params>>,
    authkey: [u8; 32],
    offered_suites: &'static [u16],
}

fn build_reality_client_hello(cfg: &RealityClientConfig) -> Result<ClientHelloOut> {
    let mut priv_bytes = [0u8; 32];
    random_bytes(&mut priv_bytes)?;
    let ephemeral_secret = StaticSecret::from(priv_bytes);
    let ephemeral_pub = PublicKey::from(&ephemeral_secret);

    let mut pq_x_bytes = [0u8; 32];
    random_bytes(&mut pq_x_bytes)?;
    let pq_x25519_secret = StaticSecret::from(pq_x_bytes);
    let pq_x25519_pub = PublicKey::from(&pq_x25519_secret);
    let (pq_mlkem_dk, pq_mlkem_ek) = MlKem768::generate(&mut OsRng);
    let pq_mlkem_ek_bytes = pq_mlkem_ek.as_bytes();

    let server_static_pub = PublicKey::from(cfg.public_key);
    let static_shared = ephemeral_secret.diffie_hellman(&server_static_pub);
    if !static_shared.was_contributory() {
        bail!("non-contributory X25519 static public key in REALITY config");
    }

    let mut client_random = [0u8; 32];
    random_bytes(&mut client_random)?;

    // Build 16-byte REALITY plaintext inside legacy_session_id[0..16]
    let mut session_id = [0u8; 32];
    session_id[0] = 26;
    session_id[1] = 9;
    session_id[2] = 8;
    session_id[3] = 0;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    session_id[4..8].copy_from_slice(&now.to_be_bytes());
    let sid_copy = cfg.short_id.len().min(8);
    session_id[8..8 + sid_copy].copy_from_slice(&cfg.short_id[..sid_copy]);

    let mut rec = Vec::with_capacity(1664);
    // Record header (version 0x0301 for browser compatibility)
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    let rec_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0]);

    // Handshake header
    let hs_start = rec.len();
    rec.push(0x01); // ClientHello
    let hs_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0, 0]);

    // legacy_version TLS 1.2 (0x0303)
    rec.extend_from_slice(&0x0303u16.to_be_bytes());
    rec.extend_from_slice(&client_random);
    rec.push(32); // session_id len
    let sid_pos = rec.len();
    rec.extend_from_slice(&session_id);

    let suites = reality_cipher_suites(crate::tls::prefer_chacha20_cipher());
    rec.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &s in suites {
        rec.extend_from_slice(&s.to_be_bytes());
    }

    // compression_methods: null
    rec.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let exts_len_pos = rec.len();
    rec.extend_from_slice(&[0, 0]);
    let exts_start = rec.len();

    // 1. SNI (0x0000) — RFC 6066 §3 forbids IPv4/IPv6 literals in host_name.
    let sni_trimmed = cfg.server_name.trim();
    let sni_is_ip = sni_trimmed
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok();
    if !sni_trimmed.is_empty() && !sni_is_ip {
        let sni_bytes = sni_trimmed.as_bytes();
        if sni_bytes.len() > 255 {
            bail!(
                "REALITY server_name exceeds 255 bytes ({})",
                sni_bytes.len()
            );
        }
        let mut sni = Vec::with_capacity(5 + sni_bytes.len());
        sni.extend_from_slice(&((3 + sni_bytes.len()) as u16).to_be_bytes());
        sni.push(0x00); // host_name
        sni.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni.extend_from_slice(sni_bytes);
        push_ext(&mut rec, 0x0000, &sni)?;
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut rec, 0x0017, &[])?;
    push_ext(&mut rec, 0xff01, &[0x00])?;

    // 3. supported_groups (0x000a): X25519MLKEM768 (PQ), x25519, secp256r1, secp384r1
    let groups: &[u16] = match cfg.fingerprint {
        Fingerprint::Firefox => &[GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018, 0x0019],
        Fingerprint::Chrome => &[GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018],
    };
    let mut gbuf = Vec::with_capacity(2 + groups.len() * 2);
    gbuf.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for &g in groups {
        gbuf.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(&mut rec, 0x000a, &gbuf)?;

    // 4. ec_point_formats (0x000b) & session_ticket (0x0023)
    push_ext(&mut rec, 0x000b, &[0x01, 0x00])?;
    push_ext(&mut rec, 0x0023, &[])?;

    // 5. ALPN (0x0010)
    if !cfg.alpn.is_empty() {
        let mut list = Vec::new();
        for p in &cfg.alpn {
            let pb = p.as_bytes();
            if pb.is_empty() || pb.len() > 255 {
                continue;
            }
            if list.len().saturating_add(1 + pb.len()) > (u16::MAX as usize) - 2 {
                bail!("REALITY ALPN extension exceeds maximum length");
            }
            list.push(pb.len() as u8);
            list.extend_from_slice(pb);
        }
        if !list.is_empty() {
            let list_len = u16::try_from(list.len())
                .map_err(|_| anyhow::anyhow!("REALITY ALPN list exceeds u16 length"))?;
            let mut alpn = Vec::with_capacity(2 + list.len());
            alpn.extend_from_slice(&list_len.to_be_bytes());
            alpn.extend_from_slice(&list);
            push_ext(&mut rec, 0x0010, &alpn)?;
        }
    }

    // 6. status_request (0x0005)
    push_ext(&mut rec, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00])?;

    // 7. signature_algorithms (0x000d) — MUST include 0x0807 (Ed25519) for REALITY!
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
    ];
    let mut sbuf = Vec::with_capacity(2 + sig_algs.len() * 2);
    sbuf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &sa in sig_algs {
        sbuf.extend_from_slice(&sa.to_be_bytes());
    }
    push_ext(&mut rec, 0x000d, &sbuf)?;

    // 8. psk_key_exchange_modes (0x002d)
    push_ext(&mut rec, 0x002d, &[0x01, 0x01])?;

    // 9. supported_versions (0x002b): TLS 1.3 only (0x0304)
    push_ext(&mut rec, 0x002b, &[0x02, 0x03, 0x04])?;

    // 10. key_share (0x0033): X25519MLKEM768 (1184 ML-KEM-768 ek || 32 X25519 pk) + X25519 (32)
    // REALITY derives its authkey from the 0x001d X25519 share, while TLS 1.3 key exchange
    // can negotiate either post-quantum X25519MLKEM768 (modern servers) or classic X25519.
    let pq_entry_len = MLKEM768_EK_LEN + 32;
    let ks_list_len = (4 + pq_entry_len) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + ks_list_len);
    ks.extend_from_slice(&(ks_list_len as u16).to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(pq_entry_len as u16).to_be_bytes());
    ks.extend_from_slice(pq_mlkem_ek_bytes.as_slice());
    ks.extend_from_slice(pq_x25519_pub.as_bytes());
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(ephemeral_pub.as_bytes());
    push_ext(&mut rec, 0x0033, &ks)?;

    // Back-fill lengths with explicit RFC 8446 §5.1 bounds checks
    let exts_len = u16::try_from(rec.len() - exts_start)
        .map_err(|_| anyhow::anyhow!("REALITY ClientHello extensions exceed u16 length"))?;
    rec[exts_len_pos..exts_len_pos + 2].copy_from_slice(&exts_len.to_be_bytes());

    let hs_len = rec.len() - hs_start - 4;
    let rec_len = rec.len() - 5;
    if rec_len > MAX_TLS_PLAINTEXT {
        bail!(
            "REALITY ClientHello exceeds maximum TLS record size ({rec_len} > {MAX_TLS_PLAINTEXT})"
        );
    }
    rec[hs_len_pos] = ((hs_len >> 16) & 0xff) as u8;
    rec[hs_len_pos + 1] = ((hs_len >> 8) & 0xff) as u8;
    rec[hs_len_pos + 2] = (hs_len & 0xff) as u8;

    rec[rec_len_pos..rec_len_pos + 2].copy_from_slice(&(rec_len as u16).to_be_bytes());

    // Compute REALITY authkey & encrypt session_id[0..16] with AES-256-GCM unconditionally
    // (Xray-core >= v25.5.16, sing-box >= 1.14, and awgm-servers always open session_id with
    // AES-256-GCM, and `reality_cipher_suites` keeps 0x1301 first so legacy `aesgcmPreferred`
    // servers also select AES-256-GCM).
    let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), static_shared.as_bytes());
    let mut authkey = [0u8; 32];
    hk.expand(b"REALITY", &mut authkey)
        .map_err(|_| anyhow::anyhow!("REALITY HKDF expand failed"))?;

    let mut aad = rec[5..].to_vec();
    let sid_offset_in_hs = sid_pos - 5;
    aad[sid_offset_in_hs..sid_offset_in_hs + 32].fill(0);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);

    let mut plain = [0u8; 16];
    plain.copy_from_slice(&rec[sid_pos..sid_pos + 16]);

    let aead = AeadCipher::new_aes256_gcm(&authkey);
    let tag = aead.seal_in_place_detached(&nonce, &aad, &mut plain)?;

    rec[sid_pos..sid_pos + 16].copy_from_slice(&plain);
    rec[sid_pos + 16..sid_pos + 32].copy_from_slice(&tag);

    Ok(ClientHelloOut {
        record: rec,
        ephemeral_secret,
        pq_x25519_secret,
        pq_mlkem_dk: Box::new(pq_mlkem_dk),
        authkey,
        offered_suites: suites,
    })
}

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768(Vec<u8>),
}

struct ServerHelloParsed {
    suite: Tls13Suite,
    key_share: ServerKeyShare,
}

fn parse_server_hello(body: &[u8], offered_suites: &[u16]) -> Result<ServerHelloParsed> {
    if body.len() < 2 + 32 + 1 {
        bail!("ServerHello too short");
    }
    if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
        bail!("server sent HelloRetryRequest (unsupported key_share group)");
    }
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 3 > body.len() {
        bail!("ServerHello truncated after session_id");
    }
    let suite_u16 = u16::from_be_bytes([body[pos], body[pos + 1]]);
    if !offered_suites.contains(&suite_u16) {
        bail!("ServerHello selected unoffered TLS 1.3 cipher suite {suite_u16:#06x}");
    }
    let suite = Tls13Suite::from_u16(suite_u16)?;
    pos += 2;
    let _compression = body[pos];
    pos += 1;

    if pos + 2 > body.len() {
        bail!("ServerHello missing extensions");
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        bail!("ServerHello extensions length mismatch");
    }
    let exts_end = pos + exts_len;

    let mut seen_supported_versions = false;
    let mut tls13_ok = false;
    let mut server_share: Option<ServerKeyShare> = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            bail!("ServerHello extension overflow");
        }
        let edata = &body[pos..pos + elen];
        pos += elen;

        match etype {
            0x002b => {
                if seen_supported_versions {
                    bail!("duplicate supported_versions extension in ServerHello");
                }
                seen_supported_versions = true;
                if edata == [0x03, 0x04] {
                    tls13_ok = true;
                }
            }
            0x0033 => {
                if server_share.is_some() {
                    bail!("duplicate key_share extension in ServerHello");
                }
                if edata.len() < 4 {
                    bail!("malformed ServerHello key_share extension");
                }
                let group = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if group == GROUP_X25519 && klen == 32 && edata.len() == 36 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&edata[4..36]);
                    server_share = Some(ServerKeyShare::X25519(k));
                } else if group == GROUP_X25519_MLKEM768
                    && klen == MLKEM768_CT_LEN + 32
                    && edata.len() == 4 + MLKEM768_CT_LEN + 32
                {
                    server_share = Some(ServerKeyShare::X25519MlKem768(edata[4..].to_vec()));
                } else {
                    bail!(
                        "unsupported or malformed ServerHello key_share group {group:#06x} (klen={klen}, len={})",
                        edata.len()
                    );
                }
            }
            _ => {}
        }
    }
    if pos != exts_end {
        bail!("ServerHello trailing bytes inside extensions block");
    }

    if !tls13_ok {
        bail!("server did not negotiate TLS 1.3");
    }
    let key_share = server_share.ok_or_else(|| {
        anyhow::anyhow!("ServerHello missing supported X25519 / X25519MLKEM768 key_share")
    })?;

    Ok(ServerHelloParsed { suite, key_share })
}

fn compute_reality_shared_secret(
    ch: &ClientHelloOut,
    key_share: &ServerKeyShare,
) -> Result<Vec<u8>> {
    match key_share {
        ServerKeyShare::X25519(server_x25519_pub) => {
            let server_ephem_pub = PublicKey::from(*server_x25519_pub);
            let ephem_shared = ch.ephemeral_secret.diffie_hellman(&server_ephem_pub);
            if !ephem_shared.was_contributory() {
                bail!("non-contributory X25519 ephemeral key_share from server");
            }
            Ok(ephem_shared.as_bytes().to_vec())
        }
        ServerKeyShare::X25519MlKem768(server_share) => {
            if server_share.len() != MLKEM768_CT_LEN + 32 {
                bail!(
                    "invalid X25519MLKEM768 server key_share length {}",
                    server_share.len()
                );
            }
            // draft-kwiatkowski-tls-ecdhe-mlkem-03 §3.2: ML-KEM-768 ct (1088) || X25519 pk (32)
            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_share[..MLKEM768_CT_LEN])
                .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 ciphertext"))?;
            let pq_ss = ch
                .pq_mlkem_dk
                .decapsulate(&ct)
                .map_err(|_| anyhow::anyhow!("ML-KEM-768 decapsulation failed"))?;
            let mut srv_x = [0u8; 32];
            srv_x.copy_from_slice(&server_share[MLKEM768_CT_LEN..MLKEM768_CT_LEN + 32]);
            let x_ss = ch.pq_x25519_secret.diffie_hellman(&PublicKey::from(srv_x));
            if !x_ss.was_contributory() {
                bail!("non-contributory X25519 component in X25519MLKEM768");
            }
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(pq_ss.as_slice());
            combined.extend_from_slice(x_ss.as_bytes());
            Ok(combined)
        }
    }
}

/// Minimal DER TLV step for verifying REALITY Ed25519 certificate signature.
fn der_next<'a>(input: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    if input.len() < 2 {
        bail!("DER truncated");
    }
    let tag = input[0];
    let len_byte = input[1];
    *input = &input[2..];
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let nbytes = (len_byte & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || input.len() < nbytes {
            bail!("DER invalid length");
        }
        let mut v = 0usize;
        for &b in &input[..nbytes] {
            v = (v << 8) | (b as usize);
        }
        *input = &input[nbytes..];
        v
    };
    if input.len() < len {
        bail!("DER value truncated");
    }
    let val = &input[..len];
    *input = &input[len..];
    Ok((tag, val))
}

fn verify_reality_certificate(cert_body: &[u8], authkey: &[u8; 32]) -> Result<[u8; 32]> {
    if cert_body.is_empty() {
        bail!("empty TLS 1.3 Certificate body");
    }
    let ctx_len = cert_body[0] as usize;
    let mut pos = 1 + ctx_len;
    if pos + 3 > cert_body.len() {
        bail!("truncated Certificate list length");
    }
    let list_len = ((cert_body[pos] as usize) << 16)
        | ((cert_body[pos + 1] as usize) << 8)
        | (cert_body[pos + 2] as usize);
    pos += 3;
    if list_len < 3 || pos + 3 > cert_body.len() {
        bail!("empty Certificate list");
    }
    let clen = ((cert_body[pos] as usize) << 16)
        | ((cert_body[pos + 1] as usize) << 8)
        | (cert_body[pos + 2] as usize);
    pos += 3;
    if clen == 0 || pos + clen > cert_body.len() {
        bail!("truncated leaf certificate DER");
    }
    let der = &cert_body[pos..pos + clen];

    // Locate Ed25519 SPKI header inside leaf DER
    const ED25519_SPKI: [u8; 12] = [
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pub_offset = der
        .windows(ED25519_SPKI.len())
        .position(|w| w == ED25519_SPKI)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "REALITY auth rejected: server returned non-Ed25519 camouflage certificate"
            )
        })?;
    let pub_start = pub_offset + ED25519_SPKI.len();
    if pub_start + 32 > der.len() {
        bail!("truncated Ed25519 public key in certificate");
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(&der[pub_start..pub_start + 32]);

    // Walk outer Certificate SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let mut outer = der;
    let (tag, cert_seq) = der_next(&mut outer)?;
    if tag != 0x30 {
        bail!("expected DER SEQUENCE for Certificate");
    }
    let mut inner = cert_seq;
    let (t1, _) = der_next(&mut inner)?;
    let (t2, _) = der_next(&mut inner)?;
    let (t3, sig_bits) = der_next(&mut inner)?;
    if t1 != 0x30 || t2 != 0x30 || t3 != 0x03 || sig_bits.len() < 2 || sig_bits[0] != 0 {
        bail!("malformed X.509 certificate signature");
    }
    let cert_sig = &sig_bits[1..];

    // REALITY proves authenticity by setting leaf cert signature = HMAC-SHA512(authkey, ed25519_pub)
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(authkey)
        .map_err(|_| anyhow::anyhow!("hmac-sha512 init failed"))?;
    mac.update(&ed_pub);
    let expected = mac.finalize().into_bytes();

    if cert_sig.len() != 64 || !bool::from(cert_sig.ct_eq(expected.as_slice())) {
        bail!(
            "REALITY certificate HMAC mismatch (wrong public_key/short_id or camouflage fallback)"
        );
    }

    Ok(ed_pub)
}

fn verify_cert_verify_ed25519(
    body: &[u8],
    ed_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<()> {
    if body.len() < 4 {
        bail!("CertificateVerify too short");
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if scheme != 0x0807 || sig_len != 64 || body.len() != 4 + sig_len {
        bail!("unexpected CertificateVerify scheme {scheme:#06x} or len {sig_len}");
    }
    let mut msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    msg.extend_from_slice(&[0x20u8; 64]);
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    msg.extend_from_slice(transcript_hash);

    let vk = VerifyingKey::from_bytes(ed_pub)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 verifying key: {e}"))?;
    let sig = Signature::from_slice(&body[4..68])
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 signature: {e}"))?;
    vk.verify(&msg, &sig)
        .map_err(|e| anyhow::anyhow!("TLS 1.3 CertificateVerify signature invalid: {e}"))
}

async fn read_tls_record_raw<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream
        .read_exact(&mut hdr)
        .await
        .context("read TLS record header")?;
    let rtype = hdr[0];
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen > MAX_TLS_RECORD_LEN + AEAD_TAG_LEN {
        bail!("TLS record exceeds maximum length: {rlen}");
    }
    let mut payload = vec![0u8; rlen];
    stream
        .read_exact(&mut payload)
        .await
        .context("read TLS record payload")?;
    Ok((rtype, hdr, payload))
}

fn decrypt_tls13_record_slice<'a>(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    buf: &'a mut [u8],
) -> Result<(u8, &'a [u8])> {
    if buf.len() < AEAD_TAG_LEN + 1 {
        bail!("TLS 1.3 ciphertext too short");
    }
    let tag_start = buf.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&buf[tag_start..]);

    let nonce = tls13_record_nonce(iv, *seq);
    let ct = &mut buf[..tag_start];
    cipher.open_in_place_detached(&nonce, hdr, ct, &tag)?;
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS seq overflow"))?;

    let mut end = ct.len();
    while end > 0 && ct[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        bail!("TLS 1.3 record missing inner content type");
    }
    let inner_type = ct[end - 1];
    Ok((inner_type, &ct[..end - 1]))
}

fn decrypt_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: &[u8; 5],
    buf: &mut Vec<u8>,
) -> Result<u8> {
    let (inner_type, plain_len) = {
        let (t, plain) = decrypt_tls13_record_slice(cipher, iv, seq, hdr, buf)?;
        (t, plain.len())
    };
    buf.truncate(plain_len);
    Ok(inner_type)
}

fn encrypt_tls13_record_into(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    inner_type: u8,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let total_cipher_len = plaintext.len() + 1 + AEAD_TAG_LEN;
    let hdr = [
        0x17u8,
        0x03,
        0x03,
        ((total_cipher_len >> 8) & 0xff) as u8,
        (total_cipher_len & 0xff) as u8,
    ];
    let start = out.len();
    out.extend_from_slice(&hdr);
    out.extend_from_slice(plaintext);
    out.push(inner_type);

    let nonce = tls13_record_nonce(iv, *seq);
    let tag = cipher.seal_in_place_detached(&nonce, &hdr, &mut out[start + 5..])?;
    out.extend_from_slice(&tag);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("TLS seq overflow"))?;
    Ok(())
}

const MAX_POST_HS_BUF: usize = 65_536;
const MAX_PENDING_KEY_UPDATES: usize = 8;

/// Pure-Rust TLS 1.3 stream supporting seamless zero-copy switch to direct raw underlying I/O
/// in either direction for `xtls-rprx-vision` (`VISION_CMD_DIRECT`).
pub struct Tls13Stream<S = TcpStream> {
    io: S,
    suite: Tls13Suite,
    read_cipher: AeadCipher,
    read_iv: [u8; AEAD_NONCE_LEN],
    read_seq: u64,
    server_app_secret: Vec<u8>,
    write_cipher: AeadCipher,
    write_iv: [u8; AEAD_NONCE_LEN],
    write_seq: u64,
    client_app_secret: Vec<u8>,

    // Read state
    raw_in: Vec<u8>,
    raw_in_pos: usize,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    post_hs_buf: Vec<u8>,
    pending_key_updates: usize,
    read_eof: bool,
    read_direct: bool,
    batch_read: bool,
    pending_err: Option<io::Error>,

    // Write state
    enc_out: Vec<u8>,
    enc_out_pos: usize,
    write_direct: bool,
    /// True ONLY while an `AsyncWrite` call is parked (`Poll::Pending`) on `io`,
    /// so `poll_read` KeyUpdate(0) best-effort flush never steals the writer's epoll waker.
    writer_parked: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13Stream<S> {
    /// Performs a complete TLS 1.3 + REALITY client handshake over `stream`.
    pub async fn connect_reality(mut stream: S, cfg: &RealityClientConfig) -> Result<Self> {
        let ch = build_reality_client_hello(cfg)?;
        let mut transcript = Transcript::new();
        transcript.update(&ch.record[5..]);

        stream
            .write_all(&ch.record)
            .await
            .context("write REALITY ClientHello")?;
        stream.flush().await?;

        // Read ServerHello (skipping optional ChangeCipherSpec, bounded against DoS)
        const MAX_HANDSHAKE_BUF: usize = 65_536;
        const MAX_CCS_RECORDS: usize = 4;
        let mut hs_buf = Vec::new();
        let mut ccs_seen = 0usize;
        let sh = loop {
            let (rtype, _hdr, payload) = read_tls_record_raw(&mut stream).await?;
            match rtype {
                0x14 => {
                    ccs_seen += 1;
                    if ccs_seen > MAX_CCS_RECORDS {
                        bail!("too many ChangeCipherSpec records during ServerHello");
                    }
                    continue;
                }
                0x15 => bail!("TLS alert during ServerHello: {:02x?}", payload),
                0x16 => {
                    if hs_buf.len().saturating_add(payload.len()) > MAX_HANDSHAKE_BUF {
                        bail!("ServerHello handshake buffer exceeded limit");
                    }
                    hs_buf.extend_from_slice(&payload);
                    if hs_buf.len() >= 4 {
                        let mtype = hs_buf[0];
                        let mlen = ((hs_buf[1] as usize) << 16)
                            | ((hs_buf[2] as usize) << 8)
                            | (hs_buf[3] as usize);
                        if mlen > MAX_HANDSHAKE_BUF {
                            bail!("ServerHello message length {mlen} exceeds limit");
                        }
                        if hs_buf.len() >= 4 + mlen {
                            if mtype != 0x02 {
                                bail!("expected ServerHello (0x02), got {mtype:#04x}");
                            }
                            let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                            transcript.update(&msg);
                            break parse_server_hello(&msg[4..], ch.offered_suites)?;
                        }
                    }
                }
                other => bail!("unexpected TLS record type {other:#04x} before ServerHello"),
            }
        };

        let suite = sh.suite;
        let ephem_shared = compute_reality_shared_secret(&ch, &sh.key_share)?;

        let zeros = vec![0u8; suite.hash_len()];
        let early_secret = hkdf_extract(suite, &zeros, &zeros);
        let derived_early = derive_secret(suite, &early_secret, b"derived", &empty_hash(suite))?;
        let handshake_secret = hkdf_extract(suite, &derived_early, &ephem_shared);

        let ch_sh_hash = transcript.hash(suite);
        let client_hs_secret =
            derive_secret(suite, &handshake_secret, b"c hs traffic", &ch_sh_hash)?;
        let server_hs_secret =
            derive_secret(suite, &handshake_secret, b"s hs traffic", &ch_sh_hash)?;

        let (client_hs_cipher, client_hs_iv) = derive_traffic_keys(suite, &client_hs_secret)?;
        let (server_hs_cipher, server_hs_iv) = derive_traffic_keys(suite, &server_hs_secret)?;
        let mut server_hs_seq = 0u64;
        let mut client_hs_seq = 0u64;

        // Read encrypted server handshake flight: EncryptedExtensions, Certificate, CertificateVerify, Finished
        let mut enc_hs_buf = Vec::with_capacity(4096);
        let mut got_ee = false;
        let mut ed_pub: Option<[u8; 32]> = None;
        let mut cert_verified = false;
        let mut server_finished_ok = false;

        while !server_finished_ok {
            let (rtype, hdr, mut payload) = read_tls_record_raw(&mut stream).await?;
            match rtype {
                0x14 => {
                    ccs_seen += 1;
                    if ccs_seen > MAX_CCS_RECORDS {
                        bail!("too many ChangeCipherSpec records during encrypted handshake");
                    }
                    continue;
                }
                0x15 => bail!("plaintext TLS alert during handshake: {:02x?}", payload),
                0x17 => {
                    let inner_type = decrypt_tls13_record(
                        &server_hs_cipher,
                        &server_hs_iv,
                        &mut server_hs_seq,
                        &hdr,
                        &mut payload,
                    )?;
                    match inner_type {
                        0x15 => bail!("encrypted TLS alert during handshake: {:02x?}", payload),
                        0x16 => {
                            if enc_hs_buf.len().saturating_add(payload.len()) > MAX_HANDSHAKE_BUF {
                                bail!("encrypted TLS handshake flight exceeds size limit");
                            }
                            enc_hs_buf.extend_from_slice(&payload);
                        }
                        other => bail!("unexpected inner TLS record {other:#04x} during handshake"),
                    }
                }
                other => {
                    bail!("unexpected TLS record type {other:#04x} during encrypted handshake")
                }
            }

            while enc_hs_buf.len() >= 4 {
                let mtype = enc_hs_buf[0];
                let mlen = ((enc_hs_buf[1] as usize) << 16)
                    | ((enc_hs_buf[2] as usize) << 8)
                    | (enc_hs_buf[3] as usize);
                if mlen > MAX_HANDSHAKE_BUF {
                    bail!("encrypted handshake message length {mlen} exceeds limit");
                }
                if enc_hs_buf.len() < 4 + mlen {
                    break;
                }
                let msg: Vec<u8> = enc_hs_buf.drain(..4 + mlen).collect();
                let body = &msg[4..];

                match mtype {
                    0x08 => {
                        // EncryptedExtensions
                        got_ee = true;
                        transcript.update(&msg);
                    }
                    0x0b => {
                        // Certificate
                        let pubkey = verify_reality_certificate(body, &ch.authkey)?;
                        ed_pub = Some(pubkey);
                        transcript.update(&msg);
                    }
                    0x0f => {
                        // CertificateVerify
                        let pk = ed_pub.as_ref().ok_or_else(|| {
                            anyhow::anyhow!("CertificateVerify before Certificate")
                        })?;
                        let th = transcript.hash(suite);
                        verify_cert_verify_ed25519(body, pk, &th)?;
                        cert_verified = true;
                        transcript.update(&msg);
                    }
                    0x14 => {
                        // Server Finished
                        if !got_ee || !cert_verified {
                            bail!(
                                "Server Finished arrived before REALITY certificate verification"
                            );
                        }
                        let th = transcript.hash(suite);
                        let fin_key = hkdf_expand_label(
                            suite,
                            &server_hs_secret,
                            b"finished",
                            &[],
                            suite.hash_len(),
                        )?;
                        let expected = tls_hmac(suite, &fin_key, &th)?;
                        if body.len() != expected.len() || !bool::from(body.ct_eq(&expected)) {
                            bail!("TLS 1.3 Server Finished MAC mismatch");
                        }
                        transcript.update(&msg);
                        server_finished_ok = true;
                        break;
                    }
                    _ => {
                        transcript.update(&msg);
                    }
                }
            }
        }

        // Derive application traffic keys
        let sf_hash = transcript.hash(suite);
        let derived_hs = derive_secret(suite, &handshake_secret, b"derived", &empty_hash(suite))?;
        let master_secret = hkdf_extract(suite, &derived_hs, &zeros);
        let client_app_secret = derive_secret(suite, &master_secret, b"c ap traffic", &sf_hash)?;
        let server_app_secret = derive_secret(suite, &master_secret, b"s ap traffic", &sf_hash)?;

        let (write_cipher, write_iv) = derive_traffic_keys(suite, &client_app_secret)?;
        let (read_cipher, read_iv) = derive_traffic_keys(suite, &server_app_secret)?;

        // Send middlebox ChangeCipherSpec + encrypted Client Finished in one write
        let c_fin_key =
            hkdf_expand_label(suite, &client_hs_secret, b"finished", &[], suite.hash_len())?;
        let c_verify = tls_hmac(suite, &c_fin_key, &sf_hash)?;
        let mut c_fin_msg = Vec::with_capacity(4 + c_verify.len());
        c_fin_msg.push(0x14);
        c_fin_msg.push(0);
        c_fin_msg.push(0);
        c_fin_msg.push(c_verify.len() as u8);
        c_fin_msg.extend_from_slice(&c_verify);

        let mut flight = Vec::with_capacity(6 + 5 + c_fin_msg.len() + 1 + AEAD_TAG_LEN);
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        encrypt_tls13_record_into(
            &client_hs_cipher,
            &client_hs_iv,
            &mut client_hs_seq,
            0x16,
            &c_fin_msg,
            &mut flight,
        )?;
        stream
            .write_all(&flight)
            .await
            .context("write Client Finished")?;
        stream.flush().await?;

        Ok(Self {
            io: stream,
            suite,
            read_cipher,
            read_iv,
            read_seq: 0,
            server_app_secret,
            write_cipher,
            write_iv,
            write_seq: 0,
            client_app_secret,
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            pending_key_updates: 0,
            read_eof: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            writer_parked: false,
        })
    }
}

impl<S> Tls13Stream<S> {
    /// Enables or disables multi-record coalescing within a single `poll_read`.
    /// Must be disabled while `xtls-rprx-vision` is scanning for `VISION_CMD_DIRECT`
    /// so a coalesced raw inner TLS record is not decrypted with the outer cipher.
    pub fn set_batch_read(&mut self, enabled: bool) {
        self.batch_read = enabled;
    }

    /// Switches read path to raw underlying TCP pass-through (used by `xtls-rprx-vision` DIRECT).
    pub fn enable_read_direct(&mut self) {
        self.read_direct = true;
    }

    /// Switches write path to raw underlying TCP pass-through (used by `xtls-rprx-vision` DIRECT).
    /// Must only be called after flushing the final TLS-encrypted Vision command record!
    pub fn enable_write_direct(&mut self) {
        self.write_direct = true;
    }

    pub fn is_read_direct(&self) -> bool {
        self.read_direct
    }

    pub fn is_write_direct(&self) -> bool {
        self.write_direct
    }

    fn compact_raw_in(&mut self) {
        if self.raw_in_pos > 0 {
            if self.raw_in_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_in_pos);
            }
            self.raw_in_pos = 0;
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
            &mut self.enc_out,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        let next_c = hkdf_expand_label(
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
                    let next_s = hkdf_expand_label(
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

                    if body[0] == 1 && !self.write_direct {
                        if self.pending_key_updates >= MAX_PENDING_KEY_UPDATES
                            || self.enc_out.len().saturating_sub(self.enc_out_pos)
                                >= MAX_TLS_PLAINTEXT * 2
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

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13Stream<S> {
    fn try_flush_pending_key_update(&mut self, cx: &mut TaskContext<'_>) {
        while !self.writer_parked
            && !self.write_direct
            && self.pending_key_updates > 0
            && self.enc_out_pos < self.enc_out.len()
        {
            match Pin::new(&mut self.io).poll_write(cx, &self.enc_out[self.enc_out_pos..]) {
                Poll::Ready(Ok(n)) if n > 0 => self.enc_out_pos += n,
                _ => break,
            }
        }
        if self.enc_out_pos >= self.enc_out.len() && !self.enc_out.is_empty() {
            self.enc_out.clear();
            self.enc_out_pos = 0;
            self.pending_key_updates = 0;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tls13Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.try_flush_pending_key_update(cx);

        // 1. Drain any already-decrypted plaintext first
        if this.plain_in_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_in_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_in_pos += n;
            if this.plain_in_pos == this.plain_in.len() {
                this.plain_in.clear();
                this.plain_in_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // 1b. Surface any deferred error captured after partial batch plaintext delivery.
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        // 2. If switched to XTLS-Vision direct mode, drain buffered raw bytes then read TcpStream directly
        if this.read_direct {
            if this.raw_in_pos < this.raw_in.len() {
                let avail = &this.raw_in[this.raw_in_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.raw_in_pos += n;
                if this.raw_in_pos == this.raw_in.len() {
                    this.raw_in.clear();
                    this.raw_in_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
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
            // Check if raw_in contains a complete TLS record
            let avail_len = this.raw_in.len() - this.raw_in_pos;
            if avail_len >= 5 {
                let slice = &this.raw_in[this.raw_in_pos..];
                let rtype = slice[0];
                let rlen = u16::from_be_bytes([slice[3], slice[4]]) as usize;
                if rlen > MAX_TLS_RECORD_LEN + AEAD_TAG_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS record too large: {rlen}"),
                    ));
                }
                if avail_len >= 5 + rlen {
                    let rec_start = this.raw_in_pos;
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&this.raw_in[rec_start..rec_start + 5]);
                    this.raw_in_pos += 5 + rlen;
                    let reset_raw = this.raw_in_pos == this.raw_in.len();

                    match rtype {
                        0x14 => {
                            if reset_raw {
                                this.raw_in.clear();
                                this.raw_in_pos = 0;
                            }
                            continue;
                        }
                        0x15 => {
                            // RFC 8446 §5: unencrypted outer alerts after handshake are invalid.
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected plaintext TLS alert after handshake",
                            ));
                        }
                        0x17 => {
                            let payload_slice =
                                &mut this.raw_in[rec_start + 5..rec_start + 5 + rlen];
                            let (inner_type, plain) = match decrypt_tls13_record_slice(
                                &this.read_cipher,
                                &this.read_iv,
                                &mut this.read_seq,
                                &hdr,
                                payload_slice,
                            ) {
                                Ok(v) => v,
                                Err(e) => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    ));
                                }
                            };
                            match inner_type {
                                0x17 => {
                                    if plain.is_empty() {
                                        if reset_raw {
                                            this.raw_in.clear();
                                            this.raw_in_pos = 0;
                                        }
                                        continue;
                                    }
                                    let n = plain.len().min(buf.remaining());
                                    buf.put_slice(&plain[..n]);
                                    if n < plain.len() {
                                        this.plain_in.extend_from_slice(&plain[n..]);
                                        this.plain_in_pos = 0;
                                    }
                                    if reset_raw {
                                        this.raw_in.clear();
                                        this.raw_in_pos = 0;
                                    }
                                    // Batch-drain additional complete records already buffered in raw_in
                                    // without blocking on another socket read (when batching is allowed).
                                    if this.batch_read && buf.remaining() > 0 && !this.read_direct {
                                        let rem_avail = this.raw_in.len() - this.raw_in_pos;
                                        if rem_avail >= 5 {
                                            let next_len = u16::from_be_bytes([
                                                this.raw_in[this.raw_in_pos + 3],
                                                this.raw_in[this.raw_in_pos + 4],
                                            ])
                                                as usize;
                                            if rem_avail >= 5 + next_len {
                                                continue;
                                            }
                                        }
                                    }
                                    return Poll::Ready(Ok(()));
                                }
                                0x16 => {
                                    let hs_copy = plain.to_vec();
                                    if reset_raw {
                                        this.raw_in.clear();
                                        this.raw_in_pos = 0;
                                    }
                                    if let Err(e) = this.handle_post_handshake_msg(&hs_copy) {
                                        fail_or_defer!(e);
                                    }
                                    // Best-effort flush of any KeyUpdate(0) reply queued by server
                                    // KeyUpdate(1) so download-only streams don't stall, without
                                    // stealing a parked writer's epoll waker.
                                    this.try_flush_pending_key_update(cx);
                                    continue;
                                }
                                0x15 => {
                                    if plain.len() >= 2 && plain[1] == 0 {
                                        this.read_eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        format!("TLS alert: {:02x?}", plain),
                                    ));
                                }
                                other => {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unexpected TLS inner content type {other:#04x}"),
                                    ));
                                }
                            }
                        }
                        other => {
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected TLS outer record type {other:#04x}"),
                            ));
                        }
                    }
                }
            }

            // If we already decrypted plaintext into `buf`, return immediately instead of waiting on I/O.
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }

            // Read directly into `raw_in` spare capacity (>= 32 KiB) so a full 16406-byte TLS 1.3
            // record fits in a single `recv()` syscall without stack zeroing or extra memcpy.
            if this.raw_in_pos > 16_384
                || (this.raw_in_pos > 0 && this.raw_in_pos == this.raw_in.len())
            {
                this.compact_raw_in();
            }
            if this.raw_in.capacity() - this.raw_in.len() < 32_768 {
                this.compact_raw_in();
                this.raw_in.reserve(32_768);
            }
            let old_len = this.raw_in.len();
            let spare = this.raw_in.spare_capacity_mut();
            let read_cap = spare.len().min(65_536);
            let expected_ptr = spare.as_ptr() as *const u8;
            let mut rbuf = ReadBuf::uninit(&mut spare[..read_cap]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    let n = filled.len();
                    if n == 0 {
                        this.read_eof = true;
                        if this.raw_in_pos < this.raw_in.len() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS 1.3 record at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    // Verify `poll_read` wrote into `spare[..read_cap]` rather than replacing `ReadBuf`.
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            this.raw_in.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        this.raw_in.extend_from_slice(&copy);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tls13Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        this.writer_parked = false;

        // Flush any pending encrypted record bytes first
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => {
                    this.writer_parked = true;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        this.enc_out.clear();
        this.enc_out_pos = 0;
        this.pending_key_updates = 0;

        if this.write_direct {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Encrypt up to 16 KiB per TLS 1.3 record
        let chunk_len = buf.len().min(MAX_TLS_PLAINTEXT);
        if let Err(e) = encrypt_tls13_record_into(
            &this.write_cipher,
            &this.write_iv,
            &mut this.write_seq,
            0x17,
            &buf[..chunk_len],
            &mut this.enc_out,
        ) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }

        // Best-effort eager flush right away so latency stays minimal
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => {
                    this.enc_out.clear();
                    this.enc_out_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.enc_out.clear();
                    this.enc_out_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        if this.enc_out_pos == this.enc_out.len() {
            this.enc_out.clear();
            this.enc_out_pos = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.writer_parked = false;
        while this.enc_out_pos < this.enc_out.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.enc_out[this.enc_out_pos..]) {
                Poll::Pending => {
                    this.writer_parked = true;
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TCP stream closed during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.enc_out_pos += n;
                }
            }
        }
        this.enc_out.clear();
        this.enc_out_pos = 0;
        this.pending_key_updates = 0;
        match Pin::new(&mut this.io).poll_flush(cx) {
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
        Pin::new(&mut self.as_mut().get_mut().io).poll_shutdown(cx)
    }
}

/// Selects the REALITY ClientHello cipher suite list.
///
/// Always keeps `TLS_AES_128_GCM_SHA256` (`0x1301`) first so `aesgcmPreferred(cipherSuites)`
/// remains `true` for 100% backward compatibility with pre-`25.5.16` Xray-core and older
/// `sagernet/reality` servers, while matching modern AES-256-GCM-only servers (`Xray >= 25.5.16`,
/// `sing-box 1.14+`, `awgm-servers`).
///
/// On pure-Rust targets without hardware AES acceleration (MIPSEL/MIPS/ARM32/RISC-V), omits
/// 14-round `TLS_AES_256_GCM_SHA384` (`0x1302`): 256-bit-preferring cover servers select
/// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), while client-order servers select 10-round
/// `TLS_AES_128_GCM_SHA256` (`0x1301`, mandatory per RFC 8446 §9.1).
const fn reality_cipher_suites(prefer_chacha20: bool) -> &'static [u16] {
    if prefer_chacha20 {
        &[
            0x1301, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        ]
    } else {
        &[
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_client_hello_seals_and_verifies_authenticator() {
        let server_priv = StaticSecret::from([0x11u8; 32]);
        let server_pub = PublicKey::from(&server_priv);

        let cfg = RealityClientConfig {
            server_name: "www.microsoft.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![0xab, 0xcd, 0xef, 0x01],
            fingerprint: Fingerprint::Chrome,
            alpn: vec![],
        };
        let out = build_reality_client_hello(&cfg).unwrap();
        assert_eq!(out.record[0], 0x16);
        assert_eq!(out.record[1], 0x03);
        assert_eq!(out.record[2], 0x01);

        // Server side reproduces authkey & decrypts session_id
        let hs = &out.record[5..];
        assert_eq!(hs[0], 0x01); // ClientHello
        let client_random = &hs[6..38];
        let sid_encrypted = &hs[39..71];

        let mut aad = hs.to_vec();
        aad[39..71].fill(0);

        let client_pub = PublicKey::from(&out.ephemeral_secret);
        let shared = server_priv.diffie_hellman(&client_pub);
        let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), shared.as_bytes());
        let mut authkey = [0u8; 32];
        hk.expand(b"REALITY", &mut authkey).unwrap();
        assert_eq!(authkey, out.authkey);

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&client_random[20..32]);
        let mut plain = sid_encrypted[0..16].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sid_encrypted[16..32]);
        let aead = AeadCipher::new_aes256_gcm(&authkey);
        aead.open_in_place_detached(&nonce, &aad, &mut plain, &tag)
            .unwrap();
        assert_eq!(&plain[0..4], &[26, 9, 8, 0]);
        assert_eq!(&plain[8..12], &[0xab, 0xcd, 0xef, 0x01]);
    }

    #[test]
    fn reality_client_hello_includes_pq_mlkem768_and_decapsulates_server_share() {
        use ml_kem::kem::{Encapsulate, EncapsulationKey};

        let server_priv = StaticSecret::from([0x22u8; 32]);
        let server_pub = PublicKey::from(&server_priv);
        let cfg = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![0x01, 0x02, 0x03, 0x04],
            fingerprint: Fingerprint::Firefox,
            alpn: vec!["h2".to_string()],
        };
        let out = build_reality_client_hello(&cfg).unwrap();

        // Parse ClientHello key_share extension (0x0033) and verify both 0x11ec and 0x001d exist
        let hs = &out.record[5..];
        let sid_len = hs[38] as usize;
        let mut p = 39 + sid_len;
        let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2 + cs_len;
        let comp_len = hs[p] as usize;
        p += 1 + comp_len;
        let exts_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
        p += 2;
        let exts_end = p + exts_len;

        let mut pq_client_share: Option<Vec<u8>> = None;
        let mut x25519_client_share: Option<Vec<u8>> = None;
        while p + 4 <= exts_end {
            let et = u16::from_be_bytes([hs[p], hs[p + 1]]);
            let el = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
            let ed = &hs[p + 4..p + 4 + el];
            if et == 0x0033 {
                let mut kp = 2;
                while kp + 4 <= ed.len() {
                    let grp = u16::from_be_bytes([ed[kp], ed[kp + 1]]);
                    let kl = u16::from_be_bytes([ed[kp + 2], ed[kp + 3]]) as usize;
                    let kd = &ed[kp + 4..kp + 4 + kl];
                    if grp == GROUP_X25519_MLKEM768 {
                        pq_client_share = Some(kd.to_vec());
                    } else if grp == GROUP_X25519 {
                        x25519_client_share = Some(kd.to_vec());
                    }
                    kp += 4 + kl;
                }
            }
            p += 4 + el;
        }

        let pq_share = pq_client_share.expect("ClientHello must include 0x11ec X25519MLKEM768");
        assert_eq!(pq_share.len(), MLKEM768_EK_LEN + 32);
        let x_share = x25519_client_share.expect("ClientHello must include 0x001d X25519");
        assert_eq!(x_share.len(), 32);
        assert_eq!(
            x_share.as_slice(),
            PublicKey::from(&out.ephemeral_secret).as_bytes()
        );

        // Simulate server encapsulating ML-KEM-768 + X25519 and building a ServerHello
        let ek_enc = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(
            &pq_share[..MLKEM768_EK_LEN],
        )
        .unwrap();
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_enc);
        let (ct, server_pq_ss) = ek.encapsulate(&mut OsRng).unwrap();
        let srv_x_priv = StaticSecret::from([0x77u8; 32]);
        let srv_x_pub = PublicKey::from(&srv_x_priv);
        let mut cli_pq_x = [0u8; 32];
        cli_pq_x.copy_from_slice(&pq_share[MLKEM768_EK_LEN..]);
        let server_x_ss = srv_x_priv.diffie_hellman(&PublicKey::from(cli_pq_x));

        let mut expected_ss = Vec::with_capacity(64);
        expected_ss.extend_from_slice(server_pq_ss.as_slice());
        expected_ss.extend_from_slice(server_x_ss.as_bytes());

        // Construct synthetic ServerHello selecting 0x11ec and verify parse_server_hello + decapsulate
        let mut sh = Vec::new();
        sh.extend_from_slice(&0x0303u16.to_be_bytes());
        sh.extend_from_slice(&[0x44u8; 32]); // random
        sh.push(0); // session_id len
        sh.extend_from_slice(&0x1301u16.to_be_bytes()); // AES-128-GCM-SHA256
        sh.push(0); // compression
        let mut exts = Vec::new();
        push_ext(&mut exts, 0x002b, &[0x03, 0x04]).unwrap();
        let mut ks = Vec::with_capacity(4 + MLKEM768_CT_LEN + 32);
        ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
        ks.extend_from_slice(&((MLKEM768_CT_LEN + 32) as u16).to_be_bytes());
        ks.extend_from_slice(ct.as_slice());
        ks.extend_from_slice(srv_x_pub.as_bytes());
        push_ext(&mut exts, 0x0033, &ks).unwrap();
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);

        let parsed = parse_server_hello(&sh, out.offered_suites).unwrap();
        assert_eq!(parsed.suite, Tls13Suite::Aes128GcmSha256);
        let client_ss = compute_reality_shared_secret(&out, &parsed.key_share).unwrap();
        assert_eq!(client_ss, expected_ss);
    }

    #[test]
    fn reality_rejects_oversized_client_hello_and_malformed_server_hello() {
        let server_pub = PublicKey::from(&StaticSecret::from([0x33u8; 32]));

        // Oversized SNI (> 255 bytes)
        let bad_sni = RealityClientConfig {
            server_name: "a".repeat(256),
            public_key: server_pub.to_bytes(),
            short_id: vec![],
            fingerprint: Fingerprint::Chrome,
            alpn: vec![],
        };
        assert!(build_reality_client_hello(&bad_sni).is_err());

        // Oversized ALPN pushing ClientHello past MAX_TLS_PLAINTEXT (16,384 bytes)
        let huge_alpn = RealityClientConfig {
            server_name: "example.com".to_string(),
            public_key: server_pub.to_bytes(),
            short_id: vec![],
            fingerprint: Fingerprint::Chrome,
            alpn: vec!["x".repeat(200); 80],
        };
        assert!(build_reality_client_hello(&huge_alpn).is_err());

        let make_sh = |exts: &[u8], trailing: &[u8]| {
            let mut sh = Vec::new();
            sh.extend_from_slice(&0x0303u16.to_be_bytes());
            sh.extend_from_slice(&[0x55u8; 32]);
            sh.push(0);
            sh.extend_from_slice(&0x1301u16.to_be_bytes());
            sh.push(0);
            sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            sh.extend_from_slice(exts);
            sh.extend_from_slice(trailing);
            sh
        };

        let mut x25519_ks = Vec::new();
        x25519_ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        x25519_ks.extend_from_slice(&32u16.to_be_bytes());
        x25519_ks.extend_from_slice(&[0x7au8; 32]);

        // Duplicate 0x0033 key_share must be rejected
        let mut dup_ks = Vec::new();
        push_ext(&mut dup_ks, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_ks, 0x0033, &x25519_ks).unwrap();
        push_ext(&mut dup_ks, 0x0033, &x25519_ks).unwrap();
        let all_suites = reality_cipher_suites(false);
        assert!(parse_server_hello(&make_sh(&dup_ks, &[]), all_suites).is_err());

        // Duplicate 0x002b supported_versions must be rejected
        let mut dup_sv = Vec::new();
        push_ext(&mut dup_sv, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_sv, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut dup_sv, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&dup_sv, &[]), all_suites).is_err());

        // Truncated 0x0033 followed by valid 0x0033 must be rejected
        let mut bad_ks = Vec::new();
        push_ext(&mut bad_ks, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut bad_ks, 0x0033, &[0x00, 0x1d]).unwrap();
        push_ext(&mut bad_ks, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&bad_ks, &[]), all_suites).is_err());

        // Valid extensions + trailing garbage outside extensions must be rejected
        let mut valid_exts = Vec::new();
        push_ext(&mut valid_exts, 0x002b, &[0x03, 0x04]).unwrap();
        push_ext(&mut valid_exts, 0x0033, &x25519_ks).unwrap();
        assert!(parse_server_hello(&make_sh(&valid_exts, &[]), all_suites).is_ok());
        assert!(parse_server_hello(&make_sh(&valid_exts, &[0x00]), all_suites).is_err());

        // Trailing 2 bytes inside extensions block must be rejected
        let mut trailing_inner = valid_exts.clone();
        trailing_inner.extend_from_slice(&[0xaa, 0xbb]);
        assert!(parse_server_hello(&make_sh(&trailing_inner, &[]), all_suites).is_err());
    }

    fn make_test_tls13_stream<S>(io: S, key: [u8; 16], iv: [u8; 12]) -> Tls13Stream<S> {
        Tls13Stream {
            io,
            suite: Tls13Suite::Aes128GcmSha256,
            read_cipher: AeadCipher::new_aes128_gcm(&key),
            read_iv: iv,
            read_seq: 0,
            server_app_secret: vec![0x11u8; 32],
            write_cipher: AeadCipher::new_aes128_gcm(&key),
            write_iv: iv,
            write_seq: 0,
            client_app_secret: vec![0x22u8; 32],
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            pending_key_updates: 0,
            read_eof: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            writer_parked: false,
        }
    }

    #[tokio::test]
    async fn tls13_batch_read_preserves_plaintext_and_defers_subsequent_error() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 12];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;

        // Coalesce one valid TLS 1.3 app-data record + one fatal TLS alert record in one write.
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, b"valid-first", &mut wire).unwrap();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x15, &[2, 40], &mut wire).unwrap();

        let (mut srv, cli) = tokio::io::duplex(4096);
        srv.write_all(&wire).await.unwrap();
        drop(srv);

        let mut tls = make_test_tls13_stream(cli, key, iv);
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"valid-first");

        let err = tls.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn vision_coalesced_direct_record_does_not_decrypt_inner_tls() {
        let key = [0x33u8; 16];
        let iv = [0x11u8; 12];
        let uuid = [0xaa; 16];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;

        // First outer REALITY record: VLESS response [0, 0] + Vision frame with CMD_DIRECT (2)
        // carrying a tiny inner TLS app-data snippet, followed IMMEDIATELY in the same TCP read
        // by a raw unencrypted-by-outer-cipher inner TLS record (0x17 0x03 0x03 ...).
        let mut vless_vision = vec![0u8, 0u8];
        vless_vision.extend_from_slice(&uuid);
        vless_vision.push(2); // VISION_CMD_DIRECT
        vless_vision.extend_from_slice(&(5u16).to_be_bytes());
        vless_vision.extend_from_slice(&(0u16).to_be_bytes());
        vless_vision.extend_from_slice(b"inner");

        let raw_inner_tls_record = [
            0x17u8, 0x03, 0x03, 0x00, 0x06, b'r', b'a', b'w', b'T', b'L', b'S',
        ];
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, &vless_vision, &mut wire).unwrap();
        wire.extend_from_slice(&raw_inner_tls_record);

        let (mut srv, cli) = tokio::io::duplex(4096);
        srv.write_all(&wire).await.unwrap();
        drop(srv);

        let tls = make_test_tls13_stream(cli, key, iv);
        let mut vision = crate::vision::VisionTls13Stream::new(tls, uuid, Vec::new(), true);
        let mut out = Vec::new();
        vision.read_to_end(&mut out).await.unwrap();
        let mut expected = Vec::from(&b"inner"[..]);
        expected.extend_from_slice(&raw_inner_tls_record);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn tls13_read_handles_replaced_readbuf_safely() {
        struct ReplacingReader {
            data: Vec<u8>,
            sent: bool,
        }
        impl AsyncRead for ReplacingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.sent {
                    return Poll::Ready(Ok(()));
                }
                self.sent = true;
                // Deliberately replace `buf` with a slice NOT backed by `raw_in`'s spare capacity.
                let leaked: &'static mut [u8] = Box::leak(self.data.clone().into_boxed_slice());
                let len = leaked.len();
                *buf = ReadBuf::new(leaked);
                buf.advance(len);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for ReplacingReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                b: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let key = [0x55u8; 16];
        let iv = [0x66u8; 12];
        let cipher = AeadCipher::new_aes128_gcm(&key);
        let mut seq = 0u64;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(&cipher, &iv, &mut seq, 0x17, b"safe-readbuf", &mut wire)
            .unwrap();

        let reader = ReplacingReader {
            data: wire,
            sent: false,
        };
        let mut tls = make_test_tls13_stream(reader, key, iv);
        let mut out = [0u8; 32];
        let n = tls.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"safe-readbuf");
    }

    #[test]
    fn reality_cipher_suites_keeps_aesgcm_preferred_and_omits_aes256_without_hw_aes() {
        let no_hw_aes = reality_cipher_suites(true);
        assert_eq!(no_hw_aes[0], 0x1301);
        assert!(no_hw_aes.contains(&0x1303));
        assert!(!no_hw_aes.contains(&0x1302));

        let hw_aes = reality_cipher_suites(false);
        assert_eq!(hw_aes[0], 0x1301);
        assert!(hw_aes.contains(&0x1302));
        assert!(hw_aes.contains(&0x1303));

        // RFC 8446 §4.1.3: ServerHello selecting unoffered 0x1302 must be rejected when omitted.
        let mut exts = Vec::new();
        push_ext(&mut exts, 0x002b, &[0x03, 0x04]).unwrap();
        let mut ks = Vec::new();
        ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.extend_from_slice(&[0x7au8; 32]);
        push_ext(&mut exts, 0x0033, &ks).unwrap();
        let mut sh_1302 = Vec::new();
        sh_1302.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_1302.extend_from_slice(&[0x55u8; 32]);
        sh_1302.push(0);
        sh_1302.extend_from_slice(&0x1302u16.to_be_bytes());
        sh_1302.push(0);
        sh_1302.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_1302.extend_from_slice(&exts);

        assert!(parse_server_hello(&sh_1302, no_hw_aes).is_err());
        assert_eq!(
            parse_server_hello(&sh_1302, hw_aes).unwrap().suite,
            Tls13Suite::Aes256GcmSha384
        );
    }

    #[tokio::test]
    async fn tls13_post_handshake_key_update_rotates_read_and_write_keys() {
        let suite = Tls13Suite::Aes128GcmSha256;
        let s_secret = vec![0x31u8; 32];
        let c_secret = vec![0x42u8; 32];
        let (s_cip0, s_iv0) = derive_traffic_keys(suite, &s_secret).unwrap();
        let (c_cip0, c_iv0) = derive_traffic_keys(suite, &c_secret).unwrap();

        let (mut srv, cli) = tokio::io::duplex(8192);
        let mut tls = Tls13Stream {
            io: cli,
            suite,
            read_cipher: derive_traffic_keys(suite, &s_secret).unwrap().0,
            read_iv: s_iv0,
            read_seq: 0,
            server_app_secret: s_secret.clone(),
            write_cipher: derive_traffic_keys(suite, &c_secret).unwrap().0,
            write_iv: c_iv0,
            write_seq: 0,
            client_app_secret: c_secret.clone(),
            raw_in: Vec::with_capacity(32 * 1024),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(32 * 1024),
            plain_in_pos: 0,
            post_hs_buf: Vec::new(),
            pending_key_updates: 0,
            read_eof: false,
            read_direct: false,
            batch_read: true,
            pending_err: None,
            enc_out: Vec::with_capacity(32 * 1024),
            enc_out_pos: 0,
            write_direct: false,
            writer_parked: false,
        };

        // Server sends KeyUpdate(1) under s_cip0, then app data under rotated s_cip1.
        let mut s_seq0 = 0u64;
        let mut wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip0,
            &s_iv0,
            &mut s_seq0,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x01],
            &mut wire,
        )
        .unwrap();
        let next_s = hkdf_expand_label(suite, &s_secret, b"traffic upd", &[], 32).unwrap();
        let (s_cip1, s_iv1) = derive_traffic_keys(suite, &next_s).unwrap();
        let mut s_seq1 = 0u64;
        encrypt_tls13_record_into(&s_cip1, &s_iv1, &mut s_seq1, 0x17, b"after-ku", &mut wire)
            .unwrap();
        srv.write_all(&wire).await.unwrap();

        let mut got = [0u8; 32];
        let n = tls.read(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"after-ku");

        // Client's next write must be encrypted under rotated c_cip1, after KeyUpdate(0) under c_cip0.
        tls.write_all(b"client-new-key").await.unwrap();
        tls.flush().await.unwrap();

        let mut c_seq0 = 0u64;
        let (outer0, hdr0, mut pay0) = read_tls_record_raw(&mut srv).await.unwrap();
        assert_eq!(outer0, 0x17);
        let t0 = decrypt_tls13_record(&c_cip0, &c_iv0, &mut c_seq0, &hdr0, &mut pay0).unwrap();
        assert_eq!(t0, 0x16);
        assert_eq!(pay0, vec![0x18, 0x00, 0x00, 0x01, 0x00]);

        let next_c = hkdf_expand_label(suite, &c_secret, b"traffic upd", &[], 32).unwrap();
        let (c_cip1, c_iv1) = derive_traffic_keys(suite, &next_c).unwrap();
        let mut c_seq1 = 0u64;
        let (outer1, hdr1, mut pay1) = read_tls_record_raw(&mut srv).await.unwrap();
        assert_eq!(outer1, 0x17);
        let t1 = decrypt_tls13_record(&c_cip1, &c_iv1, &mut c_seq1, &hdr1, &mut pay1).unwrap();
        assert_eq!(t1, 0x17);
        assert_eq!(&pay1, b"client-new-key");

        // Invalid KeyUpdate(2) must be rejected.
        let mut bad_wire = Vec::new();
        encrypt_tls13_record_into(
            &s_cip1,
            &s_iv1,
            &mut s_seq1,
            0x16,
            &[0x18, 0x00, 0x00, 0x01, 0x02],
            &mut bad_wire,
        )
        .unwrap();
        srv.write_all(&bad_wire).await.unwrap();
        let err = tls.read(&mut got).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
