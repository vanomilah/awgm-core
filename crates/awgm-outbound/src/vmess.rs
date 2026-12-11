use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update as ShakeUpdate, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

use awgm_crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher};
use awgm_crypto::random_bytes;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, dial_tcp_stream};
use crate::multiplex::{MuxOptions, MuxPool, sing_mux_target};
use crate::replay::ReplayReader;
use crate::transport::{StreamSecurity, StreamTransport};

const VMESS_MAGIC_UUID_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const VMESS_KDF_SALT_BASE: &[u8] = b"VMess AEAD KDF";
const VMESS_OPT_CHUNK_STREAM: u8 = 0x01;
const VMESS_OPT_CHUNK_MASKING: u8 = 0x04;
const VMESS_OPT_GLOBAL_PADDING: u8 = 0x08;
const VMESS_OPT_AUTH_LENGTH: u8 = 0x10;

const VMESS_SEC_AES_128_GCM: u8 = 0x03;
const VMESS_SEC_CHACHA20_POLY1305: u8 = 0x04;
const VMESS_SEC_NONE: u8 = 0x05;

const VMESS_CMD_TCP: u8 = 0x01;
const VMESS_CMD_UDP: u8 = 0x02;
const VMESS_CMD_MUX: u8 = 0x03;

const VMESS_XUDP_STATUS_NEW: u8 = 0x01;
const VMESS_XUDP_STATUS_KEEP: u8 = 0x02;
const VMESS_XUDP_STATUS_END: u8 = 0x03;
const VMESS_XUDP_STATUS_KEEPALIVE: u8 = 0x04;
const VMESS_XUDP_OPT_DATA: u8 = 0x01;
const VMESS_XUDP_OPT_ERROR: u8 = 0x02;
const VMESS_XUDP_NET_UDP: u8 = 0x02;

const PACKETADDR_MAGIC_HOST: &str = "sp.packet-addr.v2fly.arpa";

// Match upstream `sing-vmess` WriteChunkSize = 15000 so ciphertext + 16B tag + 64B pad stays <= 16384B ReadChunkSize.
const VMESS_MAX_CHUNK_PLAINTEXT: usize = 15_000;
const VMESS_MAX_WIRE_CHUNK: usize = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl VmessSecurity {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("auto") => {
                // Match sing-box auto heuristic: AES-128-GCM on HW-AES/64-bit targets, ChaCha20 on SW-only 32-bit MIPS.
                if awgm_crypto::has_hw_asm_crypto() || cfg!(target_pointer_width = "64") {
                    Ok(Self::Aes128Gcm)
                } else {
                    Ok(Self::ChaCha20Poly1305)
                }
            }
            Some("aes-128-gcm") => Ok(Self::Aes128Gcm),
            Some("chacha20-poly1305") => Ok(Self::ChaCha20Poly1305),
            Some("none") => Ok(Self::None),
            Some("zero") => Ok(Self::Zero),
            Some(other) => bail!("unsupported VMess security '{other}'"),
        }
    }

    fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => VMESS_SEC_AES_128_GCM,
            Self::ChaCha20Poly1305 => VMESS_SEC_CHACHA20_POLY1305,
            // Upstream `sing-vmess` / Xray / V2Ray map both `none` and `zero` to SecurityTypeNone (0x05).
            Self::None | Self::Zero => VMESS_SEC_NONE,
        }
    }

    fn is_aead(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    fn build_cipher(self, key16: &[u8; 16]) -> Option<AeadCipher> {
        match self {
            Self::Aes128Gcm => Some(AeadCipher::new_aes128_gcm(key16)),
            Self::ChaCha20Poly1305 => {
                let mut k32 = [0u8; 32];
                let d1 = Md5::digest(key16);
                let d2 = Md5::digest(d1);
                k32[..16].copy_from_slice(&d1);
                k32[16..].copy_from_slice(&d2);
                Some(AeadCipher::new_chacha20_poly1305(&k32))
            }
            Self::None | Self::Zero => None,
        }
    }
}

// ---- VMess AEAD Cryptographic Primitives (bit-exact to V2Ray / sing-vmess) ----

pub fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    Md5Digest::update(&mut h, uuid);
    Md5Digest::update(&mut h, VMESS_MAGIC_UUID_SUFFIX);
    let out = h.finalize();
    let mut k = [0u8; 16];
    k.copy_from_slice(&out);
    k
}

/// Recursive HMAC-SHA256 KDF defined by V2Ray VMess AEAD (`v2ray-core/proxy/vmess/aead/kdf.go`).
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_recursive(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if path.is_empty() {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(VMESS_KDF_SALT_BASE)
                .expect("HMAC accepts any key length");
            hmac::Mac::update(&mut mac, data);
            let mut out = [0u8; 32];
            out.copy_from_slice(&mac.finalize().into_bytes());
            return out;
        }
        let (&salt, parent) = path.split_last().expect("non-empty path");
        let mut key_block = [0u8; 64];
        if salt.len() > 64 {
            let hashed = eval_recursive(parent, salt);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..salt.len()].copy_from_slice(salt);
        }
        let mut inner_in = Vec::with_capacity(64 + data.len());
        for &b in &key_block {
            inner_in.push(b ^ 0x36);
        }
        inner_in.extend_from_slice(data);
        let inner_hash = eval_recursive(parent, &inner_in);

        let mut outer_in = [0u8; 96];
        for (i, &b) in key_block.iter().enumerate() {
            outer_in[i] = b ^ 0x5c;
        }
        outer_in[64..].copy_from_slice(&inner_hash);
        eval_recursive(parent, &outer_in)
    }

    eval_recursive(path, key)
}

pub fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn create_auth_id(cmd_key: &[u8; 16], unix_ts: u64, rand4: [u8; 4]) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&unix_ts.to_be_bytes());
    plain[8..12].copy_from_slice(&rand4);
    let crc = crc32_ieee(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_key = vmess_kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
    let cipher = Aes128::new(GenericArray::from_slice(&auth_key));
    let mut block = GenericArray::clone_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn vmess_chunk_nonce(count: u16, iv16: &[u8; 16]) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[0..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..12].copy_from_slice(&iv16[2..12]);
    nonce
}

fn sha256_first16(data: &[u8]) -> [u8; 16] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn encode_vmess_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("invalid VMess domain length {}", b.len());
            }
            out.push(2);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(3);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    Ok(())
}

fn decode_vmess_addr_slice(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    if buf.len() < 3 {
        bail!("VMess address truncated");
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    match buf[2] {
        1 => {
            if buf.len() < 7 {
                bail!("VMess IPv4 address truncated");
            }
            let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        2 => {
            if buf.len() < 4 {
                bail!("VMess domain length truncated");
            }
            let dlen = buf[3] as usize;
            if buf.len() < 4 + dlen {
                bail!("VMess domain bytes truncated");
            }
            let host = std::str::from_utf8(&buf[4..4 + dlen])
                .context("VMess domain invalid UTF-8")?
                .to_string();
            Ok((TargetAddr::Domain(host, port), 4 + dlen))
        }
        3 => {
            if buf.len() < 19 {
                bail!("VMess IPv6 address truncated");
            }
            let mut octs = [0u8; 16];
            octs.copy_from_slice(&buf[3..19]);
            let ip = Ipv6Addr::from(octs);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 19))
        }
        other => bail!("unsupported VMess address type {other}"),
    }
}

struct VmessHeaderSecrets {
    body_key: [u8; 16],
    body_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    response_v: u8,
    opt: u8,
}

fn build_vmess_aead_request(
    cmd_key: &[u8; 16],
    cmd: u8,
    target: &TargetAddr,
    security: VmessSecurity,
    global_padding: bool,
    authenticated_length: bool,
) -> Result<(Vec<u8>, VmessHeaderSecrets)> {
    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    let mut rand_misc = [0u8; 14]; // [0]=response_v, [1]=pad_len_seed, [2..6]=auth_rand, [6..14]=nonce
    random_bytes(&mut body_iv)?;
    random_bytes(&mut body_key)?;
    random_bytes(&mut rand_misc)?;

    let response_v = rand_misc[0];
    let pad_len = (rand_misc[1] & 0x0f) as usize;
    let mut auth_rand = [0u8; 4];
    auth_rand.copy_from_slice(&rand_misc[2..6]);
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&rand_misc[6..14]);

    let opt = if security == VmessSecurity::Zero {
        if cmd == VMESS_CMD_UDP {
            VMESS_OPT_CHUNK_STREAM
        } else {
            0u8
        }
    } else {
        let mut o = VMESS_OPT_CHUNK_STREAM | VMESS_OPT_CHUNK_MASKING;
        if global_padding && security.is_aead() {
            o |= VMESS_OPT_GLOBAL_PADDING;
        }
        if authenticated_length && security.is_aead() {
            o |= VMESS_OPT_AUTH_LENGTH;
        }
        o
    };

    let mut header = Vec::with_capacity(64 + pad_len);
    header.push(0x01); // version
    header.extend_from_slice(&body_iv);
    header.extend_from_slice(&body_key);
    header.push(response_v);
    header.push(opt);
    header.push(((pad_len as u8) << 4) | (security.wire_byte() & 0x0f));
    header.push(0x00); // reserved
    header.push(cmd);
    if cmd != VMESS_CMD_MUX {
        encode_vmess_addr(target, &mut header)?;
    }
    if pad_len > 0 {
        let start = header.len();
        header.resize(start + pad_len, 0);
        random_bytes(&mut header[start..])?;
    }
    let checksum = fnv1a_32(&header);
    header.extend_from_slice(&checksum.to_be_bytes());

    let unix_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth_id = create_auth_id(cmd_key, unix_ts, auth_rand);

    // Seal 2-byte header length with AES-128-GCM
    let len_key = vmess_kdf16(
        cmd_key,
        &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
    );
    let len_nonce_full = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
    );
    let len_nonce: [u8; 12] = len_nonce_full[..12].try_into().unwrap();
    let len_cipher = AeadCipher::new_aes128_gcm(&len_key);
    let mut len_buf = (header.len() as u16).to_be_bytes();
    let len_tag = len_cipher.seal_in_place_detached(&len_nonce, &auth_id, &mut len_buf)?;

    // Seal header body with AES-128-GCM
    let hdr_key = vmess_kdf16(cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
    let hdr_nonce_full = vmess_kdf(cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce]);
    let hdr_nonce: [u8; 12] = hdr_nonce_full[..12].try_into().unwrap();
    let hdr_cipher = AeadCipher::new_aes128_gcm(&hdr_key);
    let mut enc_hdr = header;
    let hdr_tag = hdr_cipher.seal_in_place_detached(&hdr_nonce, &auth_id, &mut enc_hdr)?;

    let mut wire = Vec::with_capacity(16 + 18 + 8 + enc_hdr.len() + 16);
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&len_buf);
    wire.extend_from_slice(&len_tag);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&enc_hdr);
    wire.extend_from_slice(&hdr_tag);

    let resp_key = sha256_first16(&body_key);
    let resp_iv = sha256_first16(&body_iv);
    Ok((
        wire,
        VmessHeaderSecrets {
            body_key,
            body_iv,
            resp_key,
            resp_iv,
            response_v,
            opt,
        },
    ))
}

fn decrypt_vmess_aead_response_len(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    buf18: &[u8; 18],
) -> Result<usize> {
    let k = vmess_kdf16(resp_key, &[b"AEAD Resp Header Len Key"]);
    let iv_full = vmess_kdf(resp_iv, &[b"AEAD Resp Header Len IV"]);
    let nonce: [u8; 12] = iv_full[..12].try_into().unwrap();
    let cip = AeadCipher::new_aes128_gcm(&k);
    let mut pt = [buf18[0], buf18[1]];
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&buf18[2..18]);
    cip.open_in_place_detached(&nonce, &[], &mut pt, &tag)
        .context("VMess AEAD response header length auth failed")?;
    Ok(u16::from_be_bytes(pt) as usize)
}

fn decrypt_vmess_aead_response_body(
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    expected_v: u8,
    ct_and_tag: &mut Vec<u8>,
) -> Result<()> {
    if ct_and_tag.len() < AEAD_TAG_LEN + 4 {
        bail!("VMess AEAD response header too short");
    }
    let k = vmess_kdf16(resp_key, &[b"AEAD Resp Header Key"]);
    let iv_full = vmess_kdf(resp_iv, &[b"AEAD Resp Header IV"]);
    let nonce: [u8; 12] = iv_full[..12].try_into().unwrap();
    let cip = AeadCipher::new_aes128_gcm(&k);
    let split = ct_and_tag.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&ct_and_tag[split..]);
    ct_and_tag.truncate(split);
    cip.open_in_place_detached(&nonce, &[], ct_and_tag, &tag)
        .context("VMess AEAD response header body auth failed")?;
    if ct_and_tag.len() < 4 || ct_and_tag[0] != expected_v {
        bail!(
            "VMess AEAD response auth byte mismatch (got {:?}, expected {expected_v})",
            ct_and_tag.first()
        );
    }
    Ok(())
}

// ---- Chunk Length Codec (plain, Shake128 Mask + GlobalPadding, AuthenticatedLength) ----

enum SizeCodec {
    Plain,
    Shake {
        xof: Box<dyn XofReader + Send>,
        global_padding: bool,
    },
    AuthLen {
        cipher: AeadCipher,
        iv: [u8; 16],
        count: u16,
        xof: Option<Box<dyn XofReader + Send>>,
    },
}

impl SizeCodec {
    /// Upstream `sing-vmess` (`protocol.go`, `chunk_length_aead.go`):
    /// - `authenticated_length` derives the length AEAD key/IV from the **request** `(body_key, body_iv)`
    ///   for BOTH request and response streams, using the session's AEAD cipher (AES-128-GCM or ChaCha20-Poly1305).
    /// - `global_padding` / `chunk_masking` Shake128 XOF always seeds from the stream's own IV (`body_iv` or `resp_iv`).
    fn new(
        security: VmessSecurity,
        opt: u8,
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
        stream_iv: &[u8; 16],
    ) -> Self {
        let global_padding = (opt & VMESS_OPT_GLOBAL_PADDING) != 0;
        let auth_len = (opt & VMESS_OPT_AUTH_LENGTH) != 0;
        let masking = (opt & VMESS_OPT_CHUNK_MASKING) != 0;

        let make_xof = || -> Box<dyn XofReader + Send> {
            let mut s = Shake128::default();
            ShakeUpdate::update(&mut s, stream_iv);
            Box::new(s.finalize_xof())
        };

        if auth_len {
            let lk = vmess_kdf16(auth_len_key, &[b"auth_len"]);
            let cipher = security
                .build_cipher(&lk)
                .unwrap_or_else(|| AeadCipher::new_aes128_gcm(&lk));
            Self::AuthLen {
                cipher,
                iv: *auth_len_iv,
                count: 0,
                xof: global_padding.then(make_xof),
            }
        } else if masking {
            Self::Shake {
                xof: make_xof(),
                global_padding,
            }
        } else {
            Self::Plain
        }
    }

    fn size_bytes(&self) -> usize {
        match self {
            Self::AuthLen { .. } => 18,
            Self::Plain | Self::Shake { .. } => 2,
        }
    }

    fn max_padding_len(&self) -> usize {
        match self {
            Self::Shake {
                global_padding: true,
                ..
            }
            | Self::AuthLen { xof: Some(_), .. } => 63,
            _ => 0,
        }
    }

    fn next_padding_len(&mut self) -> usize {
        match self {
            Self::Shake {
                xof,
                global_padding: true,
            } => {
                let mut b = [0u8; 2];
                xof.read(&mut b);
                (u16::from_be_bytes(b) % 64) as usize
            }
            Self::AuthLen { xof: Some(x), .. } => {
                let mut b = [0u8; 2];
                x.read(&mut b);
                (u16::from_be_bytes(b) % 64) as usize
            }
            _ => 0,
        }
    }

    /// Encodes the wire length header (`body_wire_len = encrypted_payload_len + pad_len`).
    /// For `AuthLen`, encodes `body_wire_len - AEAD_TAG_LEN` (i.e. `plaintext_len + pad_len`, matching sing-vmess).
    fn encode_len(
        &mut self,
        body_wire_len: usize,
        aead_overhead: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::Plain => {
                out.extend_from_slice(&(body_wire_len as u16).to_be_bytes());
            }
            Self::Shake { xof, .. } => {
                let mut m = [0u8; 2];
                xof.read(&mut m);
                let masked = (body_wire_len as u16) ^ u16::from_be_bytes(m);
                out.extend_from_slice(&masked.to_be_bytes());
            }
            Self::AuthLen {
                cipher, iv, count, ..
            } => {
                let val = body_wire_len
                    .checked_sub(aead_overhead)
                    .ok_or_else(|| anyhow::anyhow!("VMess AuthLen underflow"))?
                    as u16;
                let nonce = vmess_chunk_nonce(*count, iv);
                *count = count.wrapping_add(1);
                let mut pt = val.to_be_bytes();
                let tag = cipher.seal_in_place_detached(&nonce, &[], &mut pt)?;
                out.extend_from_slice(&pt);
                out.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    /// Decodes the wire length header and returns total body bytes to read (`encrypted_payload + pad_len`).
    fn decode_len(&mut self, hdr: &[u8], aead_overhead: usize) -> Result<usize> {
        match self {
            Self::Plain => Ok(u16::from_be_bytes([hdr[0], hdr[1]]) as usize),
            Self::Shake { xof, .. } => {
                let mut m = [0u8; 2];
                xof.read(&mut m);
                Ok((u16::from_be_bytes([hdr[0], hdr[1]]) ^ u16::from_be_bytes(m)) as usize)
            }
            Self::AuthLen {
                cipher, iv, count, ..
            } => {
                let nonce = vmess_chunk_nonce(*count, iv);
                *count = count.wrapping_add(1);
                let mut pt = [hdr[0], hdr[1]];
                let mut tag = [0u8; AEAD_TAG_LEN];
                tag.copy_from_slice(&hdr[2..18]);
                cipher
                    .open_in_place_detached(&nonce, &[], &mut pt, &tag)
                    .context("VMess authenticated chunk length auth failed")?;
                Ok((u16::from_be_bytes(pt) as usize) + aead_overhead)
            }
        }
    }
}

struct ChunkEncoder {
    cipher: Option<AeadCipher>,
    iv: [u8; 16],
    count: u16,
    size_codec: SizeCodec,
}

impl ChunkEncoder {
    fn new(
        security: VmessSecurity,
        opt: u8,
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
        stream_key: &[u8; 16],
        stream_iv: &[u8; 16],
    ) -> Self {
        Self {
            cipher: security.build_cipher(stream_key),
            iv: *stream_iv,
            count: 0,
            size_codec: SizeCodec::new(security, opt, auth_len_key, auth_len_iv, stream_iv),
        }
    }

    fn encode_chunk(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let overhead = if self.cipher.is_some() {
            AEAD_TAG_LEN
        } else {
            0
        };
        let worst_case_len = plaintext
            .len()
            .saturating_add(overhead)
            .saturating_add(self.size_codec.max_padding_len());
        if worst_case_len > VMESS_MAX_WIRE_CHUNK {
            bail!("VMess chunk too large ({worst_case_len})");
        }
        let pad_len = self.size_codec.next_padding_len();
        let body_wire_len = plaintext.len() + overhead + pad_len;
        self.size_codec.encode_len(body_wire_len, overhead, out)?;

        if let Some(ref cip) = self.cipher {
            let start = out.len();
            out.extend_from_slice(plaintext);
            let nonce = vmess_chunk_nonce(self.count, &self.iv);
            self.count = self.count.wrapping_add(1);
            let tag = cip.seal_in_place_detached(&nonce, &[], &mut out[start..])?;
            out.extend_from_slice(&tag);
        } else {
            out.extend_from_slice(plaintext);
        }

        if pad_len > 0 {
            let pstart = out.len();
            out.resize(pstart + pad_len, 0);
            random_bytes(&mut out[pstart..])?;
        }
        Ok(())
    }
}

struct ChunkDecoder {
    cipher: Option<AeadCipher>,
    iv: [u8; 16],
    count: u16,
    size_codec: SizeCodec,
}

impl ChunkDecoder {
    fn new(
        security: VmessSecurity,
        opt: u8,
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
        stream_key: &[u8; 16],
        stream_iv: &[u8; 16],
    ) -> Self {
        Self {
            cipher: security.build_cipher(stream_key),
            iv: *stream_iv,
            count: 0,
            size_codec: SizeCodec::new(security, opt, auth_len_key, auth_len_iv, stream_iv),
        }
    }

    fn overhead(&self) -> usize {
        if self.cipher.is_some() {
            AEAD_TAG_LEN
        } else {
            0
        }
    }

    fn decrypt_body(&mut self, body_with_pad: &mut Vec<u8>, pad_len: usize) -> Result<bool> {
        let overhead = self.overhead();
        if body_with_pad.len() < pad_len + overhead {
            bail!("VMess chunk shorter than padding + AEAD tag");
        }
        let ct_len = body_with_pad.len() - pad_len;
        body_with_pad.truncate(ct_len);
        if ct_len == overhead {
            // EOF marker chunk (0 bytes plaintext + optional AEAD tag, which still gets authenticated if AEAD!)
            if let Some(ref cip) = self.cipher {
                let mut tag = [0u8; AEAD_TAG_LEN];
                tag.copy_from_slice(&body_with_pad[..AEAD_TAG_LEN]);
                body_with_pad.clear();
                let nonce = vmess_chunk_nonce(self.count, &self.iv);
                self.count = self.count.wrapping_add(1);
                cip.open_in_place_detached(&nonce, &[], body_with_pad, &tag)
                    .context("VMess AEAD EOF chunk auth failed")?;
            } else {
                body_with_pad.clear();
            }
            return Ok(true);
        }
        if let Some(ref cip) = self.cipher {
            let split = body_with_pad.len() - AEAD_TAG_LEN;
            let mut tag = [0u8; AEAD_TAG_LEN];
            tag.copy_from_slice(&body_with_pad[split..]);
            body_with_pad.truncate(split);
            let nonce = vmess_chunk_nonce(self.count, &self.iv);
            self.count = self.count.wrapping_add(1);
            cip.open_in_place_detached(&nonce, &[], body_with_pad, &tag)
                .context("VMess AEAD chunk decryption failed")?;
        }
        Ok(false)
    }
}

// ---- Async TCP VMess Stream ----

const VMESS_RETAIN_CHUNK_BUF_CAP: usize = 32 * 1024;
const MAX_VMESS_BATCH_CHUNKS: usize = 16;

enum VmessReadPhase {
    RespLen {
        buf: [u8; 18],
        pos: usize,
    },
    RespBody {
        buf: Vec<u8>,
        pos: usize,
    },
    ChunkLen {
        buf: [u8; 18],
        pos: usize,
        need: usize,
    },
    ChunkBody {
        target_len: usize,
        pad_len: usize,
    },
    RawPassthrough,
    Eof,
}

struct VmessTcpStream {
    inner: ProxyStream,
    security: VmessSecurity,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    response_v: u8,
    read_phase: VmessReadPhase,
    decoder: ChunkDecoder,
    chunk_buf: Vec<u8>,
    plain_read_buf: Vec<u8>,
    plain_read_pos: usize,
    pending_err: Option<io::Error>,
    encoder: ChunkEncoder,
    write_buf: Vec<u8>,
    write_pos: usize,
    eof_sent: bool,
}

impl VmessTcpStream {
    fn new(
        inner: ProxyStream,
        security: VmessSecurity,
        req_prefix: Vec<u8>,
        secrets: VmessHeaderSecrets,
    ) -> Self {
        let encoder = ChunkEncoder::new(
            security,
            secrets.opt,
            &secrets.body_key,
            &secrets.body_iv,
            &secrets.body_key,
            &secrets.body_iv,
        );
        let decoder = ChunkDecoder::new(
            security,
            secrets.opt,
            &secrets.body_key,
            &secrets.body_iv,
            &secrets.resp_key,
            &secrets.resp_iv,
        );
        Self {
            inner,
            security,
            resp_key: secrets.resp_key,
            resp_iv: secrets.resp_iv,
            response_v: secrets.response_v,
            read_phase: VmessReadPhase::RespLen {
                buf: [0u8; 18],
                pos: 0,
            },
            decoder,
            chunk_buf: Vec::new(),
            plain_read_buf: Vec::new(),
            plain_read_pos: 0,
            pending_err: None,
            encoder,
            write_buf: req_prefix,
            write_pos: 0,
            eof_sent: false,
        }
    }
}

impl AsyncRead for VmessTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();
        let mut chunks_decoded = 0usize;

        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err: io::Error = $err;
                this.chunk_buf.clear();
                this.read_phase = VmessReadPhase::Eof;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        loop {
            if this.plain_read_pos < this.plain_read_buf.len() {
                let avail = &this.plain_read_buf[this.plain_read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.plain_read_pos += n;
                if this.plain_read_pos == this.plain_read_buf.len() {
                    this.plain_read_buf.clear();
                    this.plain_read_pos = 0;
                    if this.plain_read_buf.capacity() > VMESS_RETAIN_CHUNK_BUF_CAP {
                        this.plain_read_buf.shrink_to(0);
                    }
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if this.pending_err.is_some() {
                if buf.filled().len() > start_filled {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(this.pending_err.take().unwrap()));
            }
            if buf.filled().len() > start_filled && chunks_decoded >= MAX_VMESS_BATCH_CHUNKS {
                return Poll::Ready(Ok(()));
            }
            match &mut this.read_phase {
                VmessReadPhase::Eof => return Poll::Ready(Ok(())),
                VmessReadPhase::RawPassthrough => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                VmessReadPhase::RespLen { buf: rbuf, pos } => {
                    while *pos < 18 {
                        let mut rb = ReadBuf::new(&mut rbuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading VMess AEAD response header length",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let hdr_len =
                        decrypt_vmess_aead_response_len(&this.resp_key, &this.resp_iv, rbuf)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                    if hdr_len > 4096 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("VMess AEAD response header too large ({hdr_len})"),
                        )));
                    }
                    this.read_phase = VmessReadPhase::RespBody {
                        buf: vec![0u8; hdr_len + AEAD_TAG_LEN],
                        pos: 0,
                    };
                }
                VmessReadPhase::RespBody { buf: rbuf, pos } => {
                    while *pos < rbuf.len() {
                        let mut rb = ReadBuf::new(&mut rbuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF reading VMess AEAD response header body",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let mut body = std::mem::take(rbuf);
                    decrypt_vmess_aead_response_body(
                        &this.resp_key,
                        &this.resp_iv,
                        this.response_v,
                        &mut body,
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if this.security == VmessSecurity::Zero {
                        this.read_phase = VmessReadPhase::RawPassthrough;
                    } else {
                        let need = this.decoder.size_codec.size_bytes();
                        this.read_phase = VmessReadPhase::ChunkLen {
                            buf: [0u8; 18],
                            pos: 0,
                            need,
                        };
                    }
                }
                VmessReadPhase::ChunkLen {
                    buf: lbuf,
                    pos,
                    need,
                } => {
                    let target_len = *need;
                    while *pos < target_len {
                        let mut rb = ReadBuf::new(&mut lbuf[*pos..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if buf.filled().len() > start_filled {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => fail_or_defer!(e),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *pos == 0 {
                                        this.chunk_buf.clear();
                                        this.chunk_buf.shrink_to(0);
                                        this.read_phase = VmessReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated VMess chunk length header",
                                    ));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let pl = this.decoder.size_codec.next_padding_len();
                    let overhead = this.decoder.overhead();
                    let body_len = match this
                        .decoder
                        .size_codec
                        .decode_len(&lbuf[..target_len], overhead)
                    {
                        Ok(v) => v,
                        Err(e) => {
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string()
                            ))
                        }
                    };
                    if body_len < pl + overhead {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess chunk length smaller than padding + AEAD tag",
                        ));
                    }
                    if overhead == 0 && body_len == pl {
                        this.chunk_buf.clear();
                        this.chunk_buf.shrink_to(0);
                        this.read_phase = VmessReadPhase::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    this.chunk_buf.clear();
                    this.read_phase = VmessReadPhase::ChunkBody {
                        target_len: body_len,
                        pad_len: pl,
                    };
                }
                VmessReadPhase::ChunkBody {
                    target_len,
                    pad_len,
                } => {
                    let target = *target_len;
                    let pl = *pad_len;
                    while this.chunk_buf.len() < target {
                        let remaining = target - this.chunk_buf.len();
                        if this.chunk_buf.capacity() < target {
                            this.chunk_buf.reserve(remaining);
                        }
                        let old_len = this.chunk_buf.len();
                        let spare = this.chunk_buf.spare_capacity_mut();
                        let read_cap = spare.len().min(remaining);
                        let expected_ptr = spare.as_ptr() as *const u8;
                        let mut rb = ReadBuf::uninit(&mut spare[..read_cap]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if buf.filled().len() > start_filled {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => fail_or_defer!(e),
                            Poll::Ready(Ok(())) => {
                                let filled = rb.filled();
                                let n = filled.len();
                                if n == 0 {
                                    fail_or_defer!(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "EOF inside VMess chunk body",
                                    ));
                                }
                                if filled.as_ptr() == expected_ptr && n <= read_cap {
                                    // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                                    unsafe {
                                        this.chunk_buf.set_len(old_len + n);
                                    }
                                } else if n <= read_cap {
                                    let copy = filled.to_vec();
                                    this.chunk_buf.extend_from_slice(&copy);
                                } else {
                                    fail_or_defer!(io::Error::other(
                                        "underlying stream exceeded ReadBuf capacity",
                                    ));
                                }
                            }
                        }
                    }
                    let is_eof = match this.decoder.decrypt_body(&mut this.chunk_buf, pl) {
                        Ok(v) => v,
                        Err(e) => {
                            fail_or_defer!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string()
                            ))
                        }
                    };
                    if is_eof {
                        this.chunk_buf.clear();
                        this.chunk_buf.shrink_to(0);
                        this.read_phase = VmessReadPhase::Eof;
                        return Poll::Ready(Ok(()));
                    }
                    let need = this.decoder.size_codec.size_bytes();
                    this.read_phase = VmessReadPhase::ChunkLen {
                        buf: [0u8; 18],
                        pos: 0,
                        need,
                    };
                    if !this.chunk_buf.is_empty() {
                        let n = this.chunk_buf.len().min(buf.remaining());
                        buf.put_slice(&this.chunk_buf[..n]);
                        if n < this.chunk_buf.len() {
                            this.plain_read_buf.clear();
                            this.plain_read_buf.extend_from_slice(&this.chunk_buf[n..]);
                            this.plain_read_pos = 0;
                        }
                        chunks_decoded += 1;
                    }
                    this.chunk_buf.clear();
                    if this.chunk_buf.capacity() > VMESS_RETAIN_CHUNK_BUF_CAP {
                        this.chunk_buf.shrink_to(VMESS_RETAIN_CHUNK_BUF_CAP);
                    }
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VmessTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.security == VmessSecurity::Zero {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let n = buf.len().min(VMESS_MAX_CHUNK_PLAINTEXT);
        this.encoder
            .encode_chunk(&buf[..n], &mut this.write_buf)
            .map_err(|e| io::Error::other(e.to_string()))?;

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess write zero",
                    )));
                }
                Poll::Ready(Ok(w)) => this.write_pos += w,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.eof_sent && this.security != VmessSecurity::Zero {
            this.eof_sent = true;
            this.encoder
                .encode_chunk(&[], &mut this.write_buf)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

// ---- Native VMess UDP PacketStream (`cmd = 0x02`, each datagram = 1 VMess AEAD chunk) ----

struct VmessUdpReadState {
    rd: ReplayReader<tokio::io::ReadHalf<ProxyStream>>,
    resp_verified: bool,
    pending_chunk: Option<(usize, usize)>,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    response_v: u8,
    decoder: ChunkDecoder,
}

struct VmessUdpWriteState {
    wr: tokio::io::WriteHalf<ProxyStream>,
    pending_header: Option<Vec<u8>>,
    encoder: ChunkEncoder,
}

struct VmessUdpStream {
    target: TargetAddr,
    rd: Mutex<VmessUdpReadState>,
    wr: Mutex<VmessUdpWriteState>,
}

impl PacketStream for VmessUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            // Empty VMess chunks are interpreted as EOF markers; never emit them on live UDP sessions.
            if data.is_empty() {
                return Ok(0);
            }
            let mut st = self.wr.lock().await;
            let mut chunk_wire = Vec::with_capacity(data.len() + 96);
            st.encoder
                .encode_chunk(data, &mut chunk_wire)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            if let Some(hdr) = st.pending_header.take() {
                let mut combined = Vec::with_capacity(hdr.len() + chunk_wire.len());
                combined.extend_from_slice(&hdr);
                combined.extend_from_slice(&chunk_wire);
                st.wr.write_all(&combined).await?;
            } else {
                st.wr.write_all(&chunk_wire).await?;
            }
            st.wr.flush().await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut st = self.rd.lock().await;
            if !st.resp_verified {
                st.rd.begin();
                let mut l18 = [0u8; 18];
                st.rd.read_exact(&mut l18).await?;
                let hdr_len = decrypt_vmess_aead_response_len(&st.resp_key, &st.resp_iv, &l18)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if hdr_len > 4096 {
                    st.rd.commit();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("VMess UDP AEAD response header too large ({hdr_len})"),
                    ));
                }
                let mut body = vec![0u8; hdr_len + AEAD_TAG_LEN];
                st.rd.read_exact(&mut body).await?;
                st.rd.commit();
                decrypt_vmess_aead_response_body(
                    &st.resp_key,
                    &st.resp_iv,
                    st.response_v,
                    &mut body,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                st.resp_verified = true;
            }
            // Commit length header & cache `(body_len, pad_len)` before reading body so
            // `select!`/`timeout` cancellation never desynchronizes the Shake128 XOF or framing.
            let overhead = st.decoder.overhead();
            let (body_len, pad_len) = if let Some(pending) = st.pending_chunk {
                pending
            } else {
                st.rd.begin();
                let need = st.decoder.size_codec.size_bytes();
                let mut lbuf = [0u8; 18];
                st.rd.read_exact(&mut lbuf[..need]).await?;
                st.rd.commit();
                let pad_len = st.decoder.size_codec.next_padding_len();
                let body_len = st
                    .decoder
                    .size_codec
                    .decode_len(&lbuf[..need], overhead)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if body_len < pad_len + overhead {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess UDP chunk length smaller than padding + AEAD tag",
                    ));
                }
                if overhead == 0 && body_len == pad_len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "VMess UDP stream closed by remote",
                    ));
                }
                st.pending_chunk = Some((body_len, pad_len));
                (body_len, pad_len)
            };
            let mut cbuf = vec![0u8; body_len];
            if body_len > 0 {
                st.rd.begin();
                st.rd.read_exact(&mut cbuf).await?;
                st.rd.commit();
            }
            st.pending_chunk = None;
            let is_eof = st
                .decoder
                .decrypt_body(&mut cbuf, pad_len)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if is_eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VMess UDP stream closed by remote",
                ));
            }
            let n = cbuf.len().min(buf.len());
            buf[..n].copy_from_slice(&cbuf[..n]);
            Ok((n, self.target.clone()))
        })
    }
}

// ---- VMess XUDP (`cmd = 0x03`, `mux.cool` UDP framing matching `sing-vmess/xudp.go`) ----

struct VmessXudpWriteState {
    wr: tokio::io::WriteHalf<ProxyStream>,
    request_written: bool,
}

pub(crate) struct VmessXudpStream {
    default_target: TargetAddr,
    rd: Mutex<ReplayReader<tokio::io::ReadHalf<ProxyStream>>>,
    wr: Mutex<VmessXudpWriteState>,
}

impl VmessXudpStream {
    pub(crate) fn from_stream(stream: ProxyStream, default_target: TargetAddr) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            default_target,
            rd: Mutex::new(ReplayReader::new(rd)),
            wr: Mutex::new(VmessXudpWriteState {
                wr,
                request_written: false,
            }),
        }
    }
}

impl PacketStream for VmessXudpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if data.len() > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess XUDP datagram exceeds 65535 bytes",
                ));
            }
            let mut addr_buf = Vec::with_capacity(32);
            encode_vmess_addr(target, &mut addr_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let meta_len = (5 + addr_buf.len()) as u16;
            let mut st = self.wr.lock().await;
            let status = if !st.request_written {
                VMESS_XUDP_STATUS_NEW
            } else {
                VMESS_XUDP_STATUS_KEEP
            };
            let mut frame = Vec::with_capacity(2 + meta_len as usize + 2 + data.len());
            frame.extend_from_slice(&meta_len.to_be_bytes());
            frame.extend_from_slice(&[0x00, 0x00]); // session ID = 0
            frame.push(status);
            frame.push(VMESS_XUDP_OPT_DATA);
            frame.push(VMESS_XUDP_NET_UDP);
            frame.extend_from_slice(&addr_buf);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(data);
            st.wr.write_all(&frame).await?;
            st.wr.flush().await?;
            st.request_written = true;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rd = self.rd.lock().await;
            loop {
                rd.begin();
                let mut hdr = [0u8; 6];
                rd.read_exact(&mut hdr).await?;
                let meta_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                if meta_len < 4 {
                    rd.commit();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid VMess XUDP frame length {meta_len}"),
                    ));
                }
                let status = hdr[4];
                let opt = hdr[5];
                let mut dst = self.default_target.clone();
                match status {
                    VMESS_XUDP_STATUS_KEEP => {
                        if meta_len > 4 {
                            let mut meta = vec![0u8; meta_len - 4];
                            rd.read_exact(&mut meta).await?;
                            if meta.len() < 4 {
                                rd.commit();
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "truncated VMess XUDP address metadata",
                                ));
                            }
                            let (addr, _) = decode_vmess_addr_slice(&meta[1..]).map_err(|e| {
                                rd.commit();
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                            dst = addr;
                        }
                    }
                    VMESS_XUDP_STATUS_END => {
                        rd.commit();
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VMess XUDP stream ended",
                        ));
                    }
                    VMESS_XUDP_STATUS_KEEPALIVE => {
                        if meta_len > 4 {
                            let mut skip = vec![0u8; meta_len - 4];
                            rd.read_exact(&mut skip).await?;
                        }
                    }
                    other => {
                        rd.commit();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected VMess XUDP frame status {other}"),
                        ));
                    }
                }
                if (opt & VMESS_XUDP_OPT_ERROR) != 0 {
                    rd.commit();
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "VMess XUDP remote closed",
                    ));
                }
                if (opt & VMESS_XUDP_OPT_DATA) != 0 {
                    let mut dlen_b = [0u8; 2];
                    rd.read_exact(&mut dlen_b).await?;
                    let dlen = u16::from_be_bytes(dlen_b) as usize;
                    let mut payload = vec![0u8; dlen];
                    if dlen > 0 {
                        rd.read_exact(&mut payload).await?;
                    }
                    rd.commit();
                    if status == VMESS_XUDP_STATUS_KEEPALIVE {
                        continue;
                    }
                    let n = dlen.min(buf.len());
                    buf[..n].copy_from_slice(&payload[..n]);
                    return Ok((n, dst));
                }
                rd.commit();
            }
        })
    }
}

// ---- VMess PacketAddr (`cmd = 0x02` to `sp.packet-addr.v2fly.arpa:0`, `sing-vmess/packetaddr`) ----

struct VmessPacketAddrStream {
    inner: VmessUdpStream,
}

impl PacketStream for VmessPacketAddrStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut framed = Vec::with_capacity(19 + data.len());
            match target {
                TargetAddr::Ip(SocketAddr::V4(v4)) => {
                    framed.push(0x01);
                    framed.extend_from_slice(&v4.ip().octets());
                    framed.extend_from_slice(&v4.port().to_be_bytes());
                }
                TargetAddr::Ip(SocketAddr::V6(v6)) => {
                    framed.push(0x02);
                    framed.extend_from_slice(&v6.ip().octets());
                    framed.extend_from_slice(&v6.port().to_be_bytes());
                }
                TargetAddr::Domain(_, _) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VMess packetaddr does not support FQDN destinations",
                    ));
                }
            }
            framed.extend_from_slice(data);
            self.inner.send_to(&framed, target).await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut raw = vec![0u8; buf.len().saturating_add(19).max(2048)];
            let (got, _) = self.inner.recv_from(&mut raw).await?;
            if got < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated VMess packetaddr datagram",
                ));
            }
            let (addr, hdr_len) = match raw[0] {
                0x01 => {
                    let ip = Ipv4Addr::new(raw[1], raw[2], raw[3], raw[4]);
                    let port = u16::from_be_bytes([raw[5], raw[6]]);
                    (TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7)
                }
                0x02 => {
                    if got < 19 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated VMess packetaddr IPv6 header",
                        ));
                    }
                    let mut octs = [0u8; 16];
                    octs.copy_from_slice(&raw[1..17]);
                    let port = u16::from_be_bytes([raw[17], raw[18]]);
                    (
                        TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octs)), port)),
                        19,
                    )
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported VMess packetaddr family {other:#04x}"),
                    ));
                }
            };
            let pay = &raw[hdr_len..got];
            let n = pay.len().min(buf.len());
            buf[..n].copy_from_slice(&pay[..n]);
            Ok((n, addr))
        })
    }
}

// ---- VMess Outbound ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmessPacketEncoding {
    Native,
    Xudp,
    PacketAddr,
}

pub struct VmessOutbound {
    tag: String,
    server: TargetAddr,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    global_padding: bool,
    authenticated_length: bool,
    packet_encoding: VmessPacketEncoding,
    stream_security: StreamSecurity,
    transport: StreamTransport,
    dial_opts: DialOptions,
    mux: Option<Arc<MuxPool>>,
}

impl VmessOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("vmess '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("vmess '{}' missing server_port", cfg.tag))?;
        let uuid_str = cfg
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("vmess '{}' missing uuid", cfg.tag))?;
        let parsed_uuid = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("vmess '{}' invalid uuid '{uuid_str}'", cfg.tag))?;
        if cfg.alter_id.unwrap_or(0) != 0 {
            bail!(
                "vmess '{}' legacy alter_id != 0 is unsupported; configure AEAD (alter_id = 0)",
                cfg.tag
            );
        }
        let security = VmessSecurity::parse(cfg.security.as_deref())?;
        let packet_encoding = match cfg
            .packet_encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => VmessPacketEncoding::Native,
            Some("xudp") => VmessPacketEncoding::Xudp,
            Some("packetaddr") => VmessPacketEncoding::PacketAddr,
            Some(other) => bail!("vmess '{}' unsupported packet_encoding '{other}'", cfg.tag),
        };
        let transport_cfg = match &cfg.transport {
            Some(tf) => Some(tf.as_config().ok_or_else(|| {
                anyhow::anyhow!("vmess '{}' transport must be an object", cfg.tag)
            })?),
            None => None,
        };
        let transport = StreamTransport::from_config(transport_cfg, cfg.tls.as_ref(), host)?;
        let stream_security = StreamSecurity::from_config(cfg.tls.as_ref(), host, &transport)?;
        let mux = match &cfg.multiplex {
            Some(m) => MuxOptions::from_config(m)?.map(|o| Arc::new(MuxPool::new(o))),
            None => None,
        };

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            cmd_key: vmess_cmd_key(parsed_uuid.as_bytes()),
            security,
            global_padding: cfg.global_padding,
            authenticated_length: cfg.authenticated_length,
            packet_encoding,
            stream_security,
            transport,
            dial_opts,
            mux,
        })
    }

    async fn dial_underlay(&self, early_hdr: &[u8]) -> Result<(ProxyStream, usize)> {
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("vmess '{}' dial server {}", self.tag, self.server))?;
        let hs_timeout = self.dial_opts.connect_timeout;
        let label = format!("vmess '{}'", self.tag);
        let secured = self
            .stream_security
            .wrap_stream_with_resolver(tcp, Some(&self.dial_opts), hs_timeout, &label)
            .await?;
        self.transport
            .wrap(
                secured,
                self.stream_security.is_reality(),
                Some(early_hdr),
                hs_timeout,
            )
            .await
            .with_context(|| format!("vmess '{}' transport handshake failed", self.tag))
    }

    async fn dial_raw_vmess_stream(&self, cmd: u8, target: &TargetAddr) -> Result<ProxyStream> {
        let (req_hdr, secrets) = build_vmess_aead_request(
            &self.cmd_key,
            cmd,
            target,
            self.security,
            self.global_padding,
            self.authenticated_length,
        )?;
        let (stream, consumed) = self.dial_underlay(&req_hdr).await?;
        let remaining = req_hdr[consumed..].to_vec();
        Ok(Box::new(VmessTcpStream::new(
            stream,
            self.security,
            remaining,
            secrets,
        )) as ProxyStream)
    }

    async fn dial_raw_vmess_udp(&self, target: &TargetAddr) -> Result<VmessUdpStream> {
        let (req_hdr, secrets) = build_vmess_aead_request(
            &self.cmd_key,
            VMESS_CMD_UDP,
            target,
            self.security,
            self.global_padding,
            self.authenticated_length,
        )?;
        let (stream, consumed) = self.dial_underlay(&req_hdr).await?;
        let remaining = if consumed < req_hdr.len() {
            Some(req_hdr[consumed..].to_vec())
        } else {
            None
        };
        let encoder = ChunkEncoder::new(
            self.security,
            secrets.opt,
            &secrets.body_key,
            &secrets.body_iv,
            &secrets.body_key,
            &secrets.body_iv,
        );
        let decoder = ChunkDecoder::new(
            self.security,
            secrets.opt,
            &secrets.body_key,
            &secrets.body_iv,
            &secrets.resp_key,
            &secrets.resp_iv,
        );
        let (rd, wr) = tokio::io::split(stream);
        Ok(VmessUdpStream {
            target: target.clone(),
            rd: Mutex::new(VmessUdpReadState {
                rd: ReplayReader::new(rd),
                resp_verified: false,
                pending_chunk: None,
                resp_key: secrets.resp_key,
                resp_iv: secrets.resp_iv,
                response_v: secrets.response_v,
                decoder,
            }),
            wr: Mutex::new(VmessUdpWriteState {
                wr,
                pending_header: remaining,
                encoder,
            }),
        })
    }
}

impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "VMess"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        self.mux.is_some() || self.packet_encoding != VmessPacketEncoding::Native
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        if let Some(mux) = &self.mux {
            mux.on_network_change();
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_tcp(target, || {
                        self.dial_raw_vmess_stream(VMESS_CMD_TCP, &mux_dst)
                    })
                    .await;
            }
            self.dial_raw_vmess_stream(VMESS_CMD_TCP, target).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_udp(target, true, || {
                        self.dial_raw_vmess_stream(VMESS_CMD_TCP, &mux_dst)
                    })
                    .await;
            }
            match self.packet_encoding {
                VmessPacketEncoding::Xudp => {
                    let stream = self.dial_raw_vmess_stream(VMESS_CMD_MUX, target).await?;
                    Ok(
                        Box::new(VmessXudpStream::from_stream(stream, target.clone()))
                            as Box<dyn PacketStream>,
                    )
                }
                VmessPacketEncoding::PacketAddr => {
                    let magic = TargetAddr::Domain(PACKETADDR_MAGIC_HOST.to_string(), 0);
                    let udp = self.dial_raw_vmess_udp(&magic).await?;
                    Ok(Box::new(VmessPacketAddrStream { inner: udp }) as Box<dyn PacketStream>)
                }
                VmessPacketEncoding::Native => {
                    let udp = self.dial_raw_vmess_udp(target).await?;
                    Ok(Box::new(udp) as Box<dyn PacketStream>)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decrypt_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> (u64, [u8; 4], u32) {
        use aes::cipher::BlockDecrypt;
        let auth_key = vmess_kdf16(cmd_key, &[b"AES Auth ID Encryption"]);
        let cipher = Aes128::new(GenericArray::from_slice(&auth_key));
        let mut block = GenericArray::clone_from_slice(auth_id);
        cipher.decrypt_block(&mut block);
        let ts = u64::from_be_bytes(block[0..8].try_into().unwrap());
        let rand4: [u8; 4] = block[8..12].try_into().unwrap();
        let crc = u32::from_be_bytes(block[12..16].try_into().unwrap());
        assert_eq!(crc, crc32_ieee(&block[..12]));
        (ts, rand4, crc)
    }

    async fn run_mock_vmess_aead_server(
        mut srv: tokio::io::DuplexStream,
        cmd_key: [u8; 16],
        expected_sec: VmessSecurity,
        expected_cmd: u8,
    ) {
        // 1. Read AuthID(16) || EncLen(18) || Nonce(8)
        let mut auth_id = [0u8; 16];
        let mut enc_len = [0u8; 18];
        let mut nonce = [0u8; 8];
        srv.read_exact(&mut auth_id).await.unwrap();
        srv.read_exact(&mut enc_len).await.unwrap();
        srv.read_exact(&mut nonce).await.unwrap();
        let (_ts, _, _) = decrypt_auth_id(&cmd_key, &auth_id);

        let len_key = vmess_kdf16(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &auth_id, &nonce],
        );
        let len_iv: [u8; 12] = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &nonce],
        )[..12]
            .try_into()
            .unwrap();
        let len_cip = AeadCipher::new_aes128_gcm(&len_key);
        let mut lbuf = [enc_len[0], enc_len[1]];
        let ltag: [u8; 16] = enc_len[2..18].try_into().unwrap();
        len_cip
            .open_in_place_detached(&len_iv, &auth_id, &mut lbuf, &ltag)
            .unwrap();
        let hdr_len = u16::from_be_bytes(lbuf) as usize;

        let mut hdr_ct = vec![0u8; hdr_len + 16];
        srv.read_exact(&mut hdr_ct).await.unwrap();
        let hdr_key = vmess_kdf16(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &nonce]);
        let hdr_iv: [u8; 12] = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &nonce])
            [..12]
            .try_into()
            .unwrap();
        let hdr_cip = AeadCipher::new_aes128_gcm(&hdr_key);
        let htag: [u8; 16] = hdr_ct[hdr_len..].try_into().unwrap();
        hdr_ct.truncate(hdr_len);
        hdr_cip
            .open_in_place_detached(&hdr_iv, &auth_id, &mut hdr_ct, &htag)
            .unwrap();

        assert_eq!(hdr_ct[0], 0x01);
        let body_iv: [u8; 16] = hdr_ct[1..17].try_into().unwrap();
        let body_key: [u8; 16] = hdr_ct[17..33].try_into().unwrap();
        let response_v = hdr_ct[33];
        let opt = hdr_ct[34];
        let sec_byte = hdr_ct[35] & 0x0f;
        assert_eq!(sec_byte, expected_sec.wire_byte());
        assert_eq!(hdr_ct[37], expected_cmd);
        let expected_fnv = fnv1a_32(&hdr_ct[..hdr_ct.len() - 4]);
        let got_fnv = u32::from_be_bytes(hdr_ct[hdr_ct.len() - 4..].try_into().unwrap());
        assert_eq!(got_fnv, expected_fnv);

        // 2. Send AEAD response header (4 bytes: [response_v, 0, 0, 0])
        let resp_key = sha256_first16(&body_key);
        let resp_iv = sha256_first16(&body_iv);
        let rl_k = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let rl_iv: [u8; 12] = vmess_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"])[..12]
            .try_into()
            .unwrap();
        let mut rlen_pt = 4u16.to_be_bytes();
        let rlen_tag = AeadCipher::new_aes128_gcm(&rl_k)
            .seal_in_place_detached(&rl_iv, &[], &mut rlen_pt)
            .unwrap();

        let rb_k = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
        let rb_iv: [u8; 12] = vmess_kdf(&resp_iv, &[b"AEAD Resp Header IV"])[..12]
            .try_into()
            .unwrap();
        let mut rbody_pt = [response_v, 0, 0, 0];
        let rbody_tag = AeadCipher::new_aes128_gcm(&rb_k)
            .seal_in_place_detached(&rb_iv, &[], &mut rbody_pt)
            .unwrap();

        let mut resp_wire = Vec::new();
        resp_wire.extend_from_slice(&rlen_pt);
        resp_wire.extend_from_slice(&rlen_tag);
        resp_wire.extend_from_slice(&rbody_pt);
        resp_wire.extend_from_slice(&rbody_tag);
        srv.write_all(&resp_wire).await.unwrap();
        srv.flush().await.unwrap();

        // 3. Echo encrypted chunks back to client (matching upstream `sing-vmess`: AuthLen always uses body_key/body_iv!)
        if expected_sec == VmessSecurity::Zero && expected_cmd == VMESS_CMD_TCP {
            assert_eq!(opt, 0);
            let mut raw = [0u8; 4096];
            loop {
                let n = srv.read(&mut raw).await.unwrap();
                if n == 0 {
                    break;
                }
                srv.write_all(&raw[..n]).await.unwrap();
                srv.flush().await.unwrap();
            }
            return;
        }
        if expected_sec == VmessSecurity::Zero && expected_cmd == VMESS_CMD_UDP {
            assert_eq!(opt, VMESS_OPT_CHUNK_STREAM);
        }
        let mut dec =
            ChunkDecoder::new(expected_sec, opt, &body_key, &body_iv, &body_key, &body_iv);
        let mut enc =
            ChunkEncoder::new(expected_sec, opt, &body_key, &body_iv, &resp_key, &resp_iv);
        loop {
            let need = dec.size_codec.size_bytes();
            let mut lbuf = [0u8; 18];
            if srv.read_exact(&mut lbuf[..need]).await.is_err() {
                break;
            }
            let pad = dec.size_codec.next_padding_len();
            let body_len = dec
                .size_codec
                .decode_len(&lbuf[..need], dec.overhead())
                .unwrap();
            // Enforce upstream `sing-vmess` ReadChunkSize = 16384 limit on every incoming chunk!
            assert!(
                body_len - pad <= 16_384,
                "chunk ciphertext {} exceeded sing-vmess 16384 ReadChunkSize",
                body_len - pad
            );
            let mut cbuf = vec![0u8; body_len];
            srv.read_exact(&mut cbuf).await.unwrap();
            let is_eof = dec.decrypt_body(&mut cbuf, pad).unwrap();
            if is_eof {
                let mut eof_out = Vec::new();
                enc.encode_chunk(&[], &mut eof_out).unwrap();
                srv.write_all(&eof_out).await.unwrap();
                srv.flush().await.unwrap();
                break;
            }
            let mut out = Vec::new();
            enc.encode_chunk(&cbuf, &mut out).unwrap();
            srv.write_all(&out).await.unwrap();
            srv.flush().await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_aead_roundtrip_gcm_chacha_global_padding_auth_len_and_udp() {
        let uuid = uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let cmd_key = vmess_cmd_key(uuid.as_bytes());

        // Test all combinations: AES-128-GCM, ChaCha20-Poly1305 (including AuthLen!), Zero TCP, and >16KiB payload
        for (sec, gp, al) in [
            (VmessSecurity::Aes128Gcm, false, false),
            (VmessSecurity::ChaCha20Poly1305, true, false),
            (VmessSecurity::Aes128Gcm, true, true),
            (VmessSecurity::ChaCha20Poly1305, true, true),
            (VmessSecurity::Zero, false, false),
        ] {
            let (cli_io, srv_io) = tokio::io::duplex(131_072);
            let srv_task = tokio::spawn(run_mock_vmess_aead_server(
                srv_io,
                cmd_key,
                sec,
                VMESS_CMD_TCP,
            ));

            let target = TargetAddr::Domain("echo.example.com".to_string(), 443);
            let (req_hdr, secrets) =
                build_vmess_aead_request(&cmd_key, VMESS_CMD_TCP, &target, sec, gp, al).unwrap();
            let mut cli = VmessTcpStream::new(Box::new(cli_io), sec, req_hdr, secrets);

            // Send >16 KiB payload to verify WriteChunkSize <= 15000 splitting against sing-vmess 16384 limit
            let big: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
            cli.write_all(&big).await.unwrap();
            cli.flush().await.unwrap();
            let mut got = vec![0u8; big.len()];
            cli.read_exact(&mut got).await.unwrap();
            assert_eq!(got, big);
            cli.shutdown().await.unwrap();
            srv_task.await.unwrap();
        }

        // UDP mode roundtrip (`cmd = 0x02`) for both AES-128-GCM and Zero (opt = CHUNK_STREAM)
        for sec in [VmessSecurity::Aes128Gcm, VmessSecurity::Zero] {
            let (cli_io, srv_io) = tokio::io::duplex(65_536);
            let srv_udp = tokio::spawn(run_mock_vmess_aead_server(
                srv_io,
                cmd_key,
                sec,
                VMESS_CMD_UDP,
            ));
            let dst = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
            let (req_hdr, secrets) =
                build_vmess_aead_request(&cmd_key, VMESS_CMD_UDP, &dst, sec, true, false).unwrap();
            let enc = ChunkEncoder::new(
                sec,
                secrets.opt,
                &secrets.body_key,
                &secrets.body_iv,
                &secrets.body_key,
                &secrets.body_iv,
            );
            let dec = ChunkDecoder::new(
                sec,
                secrets.opt,
                &secrets.body_key,
                &secrets.body_iv,
                &secrets.resp_key,
                &secrets.resp_iv,
            );
            let (rd, wr) = tokio::io::split(Box::new(cli_io) as ProxyStream);
            let udp = VmessUdpStream {
                target: dst.clone(),
                rd: Mutex::new(VmessUdpReadState {
                    rd: ReplayReader::new(rd),
                    resp_verified: false,
                    pending_chunk: None,
                    resp_key: secrets.resp_key,
                    resp_iv: secrets.resp_iv,
                    response_v: secrets.response_v,
                    decoder: dec,
                }),
                wr: Mutex::new(VmessUdpWriteState {
                    wr,
                    pending_header: Some(req_hdr),
                    encoder: enc,
                }),
            };
            udp.send_to(b"udp-vmess-echo", &dst).await.unwrap();
            let mut rbuf = [0u8; 64];
            let (n, src) = udp.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(src, dst);
            assert_eq!(&rbuf[..n], b"udp-vmess-echo");
            drop(udp);
            let _ = srv_udp.await;
        }

        // XUDP (`cmd = 0x03`, `mux.cool`) roundtrip
        {
            let (cli_io, srv_io) = tokio::io::duplex(65_536);
            let srv_xudp = tokio::spawn(async move {
                // Mock XUDP echo: read New frame -> reply Keep frame with same addr & payload
                let mut s = srv_io;
                let mut hdr = [0u8; 6];
                s.read_exact(&mut hdr).await.unwrap();
                let mlen = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                assert_eq!(hdr[4], VMESS_XUDP_STATUS_NEW);
                assert_eq!(hdr[5], VMESS_XUDP_OPT_DATA);
                let mut meta = vec![0u8; mlen - 4];
                s.read_exact(&mut meta).await.unwrap();
                assert_eq!(meta[0], VMESS_XUDP_NET_UDP);
                let mut dlen_b = [0u8; 2];
                s.read_exact(&mut dlen_b).await.unwrap();
                let dlen = u16::from_be_bytes(dlen_b) as usize;
                let mut data = vec![0u8; dlen];
                s.read_exact(&mut data).await.unwrap();

                let mut resp = Vec::new();
                resp.extend_from_slice(&(mlen as u16).to_be_bytes());
                resp.extend_from_slice(&[0, 0, VMESS_XUDP_STATUS_KEEP, VMESS_XUDP_OPT_DATA]);
                resp.extend_from_slice(&meta);
                resp.extend_from_slice(&(dlen as u16).to_be_bytes());
                resp.extend_from_slice(&data);
                s.write_all(&resp).await.unwrap();
                s.flush().await.unwrap();
            });
            let dst = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
            let xudp = VmessXudpStream::from_stream(Box::new(cli_io), dst.clone());
            xudp.send_to(b"xudp-test", &dst).await.unwrap();
            let mut rbuf = [0u8; 64];
            let (n, src) = xudp.recv_from(&mut rbuf).await.unwrap();
            assert_eq!(src, dst);
            assert_eq!(&rbuf[..n], b"xudp-test");
            srv_xudp.await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_tcp_batch_read_spills_small_bufs_and_defers_subsequent_aead_error() {
        let uuid = uuid::Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let cmd_key = vmess_cmd_key(uuid.as_bytes());
        let target = TargetAddr::Domain("batch.example.com".to_string(), 443);
        let (req_hdr, secrets) = build_vmess_aead_request(
            &cmd_key,
            VMESS_CMD_TCP,
            &target,
            VmessSecurity::ChaCha20Poly1305,
            true,
            true,
        )
        .unwrap();

        let resp_key = secrets.resp_key;
        let resp_iv = secrets.resp_iv;
        let resp_v = secrets.response_v;
        let body_key = secrets.body_key;
        let body_iv = secrets.body_iv;
        let opt = secrets.opt;

        // Build raw wire response: AEAD response header + 2 valid chunks + 1 corrupted chunk.
        let mut wire = Vec::new();
        let len_key = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let len_iv_full = vmess_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"]);
        let len_iv: [u8; 12] = len_iv_full[..12].try_into().unwrap();
        let mut len_plain = 4u16.to_be_bytes().to_vec();
        let len_tag = AeadCipher::new_aes128_gcm(&len_key)
            .seal_in_place_detached(&len_iv, &[], &mut len_plain)
            .unwrap();
        wire.extend_from_slice(&len_plain);
        wire.extend_from_slice(&len_tag);

        let body_hdr_key = vmess_kdf16(&resp_key, &[b"AEAD Resp Header Key"]);
        let body_hdr_iv_full = vmess_kdf(&resp_iv, &[b"AEAD Resp Header IV"]);
        let body_hdr_iv: [u8; 12] = body_hdr_iv_full[..12].try_into().unwrap();
        let mut hdr_plain = vec![resp_v, 0, 0, 0];
        let hdr_tag = AeadCipher::new_aes128_gcm(&body_hdr_key)
            .seal_in_place_detached(&body_hdr_iv, &[], &mut hdr_plain)
            .unwrap();
        wire.extend_from_slice(&hdr_plain);
        wire.extend_from_slice(&hdr_tag);

        let mut enc = ChunkEncoder::new(
            VmessSecurity::ChaCha20Poly1305,
            opt,
            &body_key,
            &body_iv,
            &resp_key,
            &resp_iv,
        );
        enc.encode_chunk(b"FIRST-CHUNK|", &mut wire).unwrap();
        enc.encode_chunk(b"SECOND-CHUNK", &mut wire).unwrap();
        let bad_start = wire.len();
        enc.encode_chunk(b"BAD-CHUNK", &mut wire).unwrap();
        // Flip a ciphertext byte inside the 3rd chunk body (after 18-byte AuthLen header)
        wire[bad_start + 18] ^= 0xFF;

        let (cli_io, mut srv_io) = tokio::io::duplex(16_384);
        srv_io.write_all(&wire).await.unwrap();
        drop(srv_io);

        let mut cli = VmessTcpStream::new(
            Box::new(cli_io),
            VmessSecurity::ChaCha20Poly1305,
            req_hdr,
            secrets,
        );

        // Read 5 bytes first -> exercises `plain_read_buf` spill on chunk 1.
        let mut small = [0u8; 5];
        cli.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"FIRST");

        // Large read drains chunk 1 tail + chunk 2 in one batch, deferring chunk 3 AEAD error.
        let mut big = [0u8; 64];
        let n = cli.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], b"-CHUNK|SECOND-CHUNK");

        // Next read surfaces the deferred InvalidData AEAD failure.
        let err = cli.read(&mut big).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
