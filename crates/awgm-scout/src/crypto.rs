use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use base64::Engine;
use blake2::digest::consts::{U16, U32};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hmac::{Mac, SimpleHmac};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const WG_INIT_SIZE: usize = 148;
pub const WG_RESP_SIZE: usize = 92;
pub const WG_DATA_OVERHEAD: usize = 32;
pub const WG_MAX_DATA_PLAIN: usize = 2048;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const TAI64_EPOCH_OFFSET: u64 = 0x4000_0000_0000_000a;

type HmacBlake2s = SimpleHmac<Blake2s256>;

/// Zeroizes a byte slice using volatile writes + fence (`zeroize::Zeroize`) so LTO/DSE cannot elide it.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// Zeroizes an owned `String`'s heap buffer before releasing it.
pub fn zeroize_string(mut s: String) {
    s.zeroize();
}

/// Zeroizes a `Vec<u8>` across its full allocated capacity before clearing it.
pub fn zeroize_vec(v: &mut Vec<u8>) {
    v.zeroize();
}

/// Fill `buf` from the OS CSPRNG.
pub fn os_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| anyhow::anyhow!("OS RNG unavailable: {e}"))
}

/// Deterministic `splitmix64` PRNG matching `c-core/warpscout/src/main.c` for candidate shuffling/junk.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn from_os_random() -> Result<Self> {
        let mut b = [0u8; 8];
        os_random(&mut b)?;
        let mut s = u64::from_le_bytes(b);
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
        Ok(Self { state: s })
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let (chunks, rem) = out.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }
}

/// BLAKE2s-256 unkeyed hash.
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize().into()
}

/// BLAKE2s-256 over two slices.
pub fn blake2s256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// Keyed BLAKE2s-256 (used by RFC 7693 self-test KATs).
pub fn blake2s256_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut mac = <Blake2sMac<U32> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("32-byte BLAKE2s-256 key is always valid");
    blake2::digest::Update::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

/// Keyed BLAKE2s-128 (WireGuard `mac1`).
pub fn blake2s128_mac(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("32-byte BLAKE2s-128 key is always valid");
    blake2::digest::Update::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

/// HMAC-BLAKE2s-256 over multiple slices.
pub fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("valid HMAC-BLAKE2s key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// WireGuard KDF1 / KDF2 / KDF3.
pub fn wg_kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&prk, &[&[1u8]]);
    let t2 = hmac_blake2s(&prk, &[&t1, &[2u8]]);
    let t3 = hmac_blake2s(&prk, &[&t2, &[3u8]]);
    zeroize_bytes(&mut prk);
    (t1, t2, t3)
}

pub fn wg_kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&prk, &[&[1u8]]);
    let t2 = hmac_blake2s(&prk, &[&t1, &[2u8]]);
    zeroize_bytes(&mut prk);
    (t1, t2)
}

pub fn wg_kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut prk = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&prk, &[&[1u8]]);
    zeroize_bytes(&mut prk);
    t1
}

/// X25519 basepoint public key (RFC 7748 clamped).
pub fn x25519_public(priv_key: &[u8; 32]) -> [u8; 32] {
    let sec = StaticSecret::from(*priv_key);
    PublicKey::from(&sec).to_bytes()
}

/// X25519 Diffie-Hellman returning `None` on non-contributory (all-zero) shared secrets.
pub fn x25519_dh(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> Option<[u8; 32]> {
    let sec = StaticSecret::from(*priv_key);
    let pubk = PublicKey::from(*peer_pub);
    let shared = sec.diffie_hellman(&pubk);
    if !shared.was_contributory() {
        return None;
    }
    Some(shared.to_bytes())
}

/// WireGuard 12-byte ChaCha20-Poly1305 nonce: `0x00000000 || le64(counter)`.
pub fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

/// ChaCha20-Poly1305 seal with arbitrary 12-byte nonce (`out` receives `pt || 16B tag`).
pub fn aead_seal_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<()> {
    if out.len() < plaintext.len() + 16 {
        bail!("AEAD output buffer too small");
    }
    out[..plaintext.len()].copy_from_slice(plaintext);
    let cipher = ChaCha20Poly1305::new(key.into());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut out[..plaintext.len()])
        .map_err(|_| anyhow::anyhow!("AEAD seal failed"))?;
    out[plaintext.len()..plaintext.len() + 16].copy_from_slice(tag.as_slice());
    Ok(())
}

/// ChaCha20-Poly1305 open with arbitrary 12-byte nonce.
pub fn aead_open_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    if ciphertext_and_tag.len() < 16 {
        bail!("AEAD ciphertext shorter than tag");
    }
    let pt_len = ciphertext_and_tag.len() - 16;
    if out.len() < pt_len {
        bail!("AEAD plaintext output buffer too small");
    }
    out[..pt_len].copy_from_slice(&ciphertext_and_tag[..pt_len]);
    let tag = Tag::from_slice(&ciphertext_and_tag[pt_len..]);
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut out[..pt_len], tag)
        .map_err(|_| anyhow::anyhow!("AEAD tag verification failed"))?;
    Ok(pt_len)
}

/// Strictly monotonic TAI64N timestamp generator (matches `tai64n_now` in `wgcrypto.c`).
pub struct Tai64nClock {
    last: Mutex<(u64, u32)>,
}

impl Default for Tai64nClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Tai64nClock {
    pub fn new() -> Self {
        Self {
            last: Mutex::new((0, 0)),
        }
    }

    pub fn now(&self) -> [u8; 12] {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = dur.as_secs().saturating_add(TAI64_EPOCH_OFFSET);
        let mut nanos = dur.subsec_nanos();

        let mut guard = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let (last_s, last_n) = *guard;
        if secs < last_s || (secs == last_s && nanos <= last_n) {
            secs = last_s;
            nanos = last_n.saturating_add(1);
            if nanos >= 1_000_000_000 {
                secs = secs.saturating_add(1);
                nanos = 0;
            }
        }
        *guard = (secs, nanos);
        drop(guard);

        let mut out = [0u8; 12];
        out[0..8].copy_from_slice(&secs.to_be_bytes());
        out[8..12].copy_from_slice(&nanos.to_be_bytes());
        out
    }
}

/// Base64 decoder accepting standard or URL-safe alphabets and ignoring ASCII whitespace
/// (matching `b64_decode` in `wgcrypto.c:314-342`).
pub fn decode_base64_lenient(input: &str) -> Result<Vec<u8>> {
    let mut clean = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        match ch {
            '-' => clean.push('+'),
            '_' => clean.push('/'),
            _ => clean.push(ch),
        }
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let decoded = if clean.contains('=') {
        base64::engine::general_purpose::STANDARD.decode(&clean)
    } else {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean)
    };
    clean.zeroize();
    decoded.map_err(|e| anyhow::anyhow!("invalid base64: {e}"))
}

pub fn decode_key_32(raw: &str) -> Result<[u8; 32]> {
    let mut bytes = decode_base64_lenient(raw)?;
    if bytes.len() != 32 {
        zeroize_bytes(&mut bytes);
        bail!("expected 32-byte base64 key, got {} bytes", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    zeroize_bytes(&mut bytes);
    Ok(out)
}

/// Hex decoder matching `hex_decode` in `wgcrypto.c` (optional `0x`/`0X`, ignores whitespace & `:`).
pub fn decode_hex_lenient(input: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut clean = String::with_capacity(stripped.len());
    for b in stripped.bytes() {
        if b.is_ascii_whitespace() || b == b':' {
            continue;
        }
        if !b.is_ascii_hexdigit() {
            bail!("invalid hex byte '{}'", b as char);
        }
        clean.push(b as char);
    }
    if !clean.len().is_multiple_of(2) {
        bail!("odd number of hex digits");
    }
    if clean.len() / 2 > max_bytes {
        bail!("hex payload exceeds max {} bytes", max_bytes);
    }
    hex::decode(&clean).map_err(|e| anyhow::anyhow!("invalid hex: {e}"))
}

/// Precomputed static Noise_IKpsk2 identity shared across candidates targeting the same peer.
#[derive(Clone)]
pub struct WgIdentity {
    static_priv: [u8; 32],
    static_pub: [u8; 32],
    peer_pub: [u8; 32],
    psk: [u8; 32],
    static_shared: [u8; 32],
    mac1_key: [u8; 32],
    local_mac1_key: [u8; 32],
    c0: [u8; 32],
    h0: [u8; 32],
}

impl Drop for WgIdentity {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.static_priv);
        zeroize_bytes(&mut self.psk);
        zeroize_bytes(&mut self.static_shared);
        zeroize_bytes(&mut self.mac1_key);
        zeroize_bytes(&mut self.local_mac1_key);
        zeroize_bytes(&mut self.c0);
        zeroize_bytes(&mut self.h0);
    }
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

impl WgIdentity {
    pub fn new(static_priv: &[u8; 32], peer_pub: &[u8; 32], psk: &[u8; 32]) -> Result<Self> {
        let static_pub = x25519_public(static_priv);
        let Some(static_shared) = x25519_dh(static_priv, peer_pub) else {
            bail!("degenerate X25519 static shared secret");
        };
        let mac1_key = blake2s256_pair(WG_LABEL_MAC1, peer_pub);
        let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &static_pub);
        let c0 = blake2s256(WG_CONSTRUCTION);
        let h_id = blake2s256_pair(&c0, WG_IDENTIFIER);
        let h0 = blake2s256_pair(&h_id, peer_pub);
        Ok(Self {
            static_priv: *static_priv,
            static_pub,
            peer_pub: *peer_pub,
            psk: *psk,
            static_shared,
            mac1_key,
            local_mac1_key,
            c0,
            h0,
        })
    }

    pub fn static_pub(&self) -> &[u8; 32] {
        &self.static_pub
    }

    pub fn peer_pub(&self) -> &[u8; 32] {
        &self.peer_pub
    }
}

/// Per-candidate Noise_IKpsk2 handshake state and derived transport keys.
pub struct WgHandshake {
    pub local_idx: u32,
    pub remote_idx: u32,
    e_priv: [u8; 32],
    c: [u8; 32],
    h: [u8; 32],
    send_key: [u8; 32],
    recv_key: [u8; 32],
    pub send_ctr: u64,
    established: bool,
}

impl Drop for WgHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.e_priv);
        zeroize_bytes(&mut self.c);
        zeroize_bytes(&mut self.h);
        zeroize_bytes(&mut self.send_key);
        zeroize_bytes(&mut self.recv_key);
    }
}

impl WgHandshake {
    /// Build a 148-byte WireGuard Message 1 (Handshake Initiation).
    /// Applies `reserved` to bytes `[1..4]` AFTER computing `mac1` (matching `c-core/warpscout` & WARP).
    pub fn initiate(
        id: &WgIdentity,
        local_idx: u32,
        reserved: [u8; 3],
        tai64n: &[u8; 12],
    ) -> Result<(Self, [u8; WG_INIT_SIZE])> {
        let mut e_priv = [0u8; 32];
        os_random(&mut e_priv)?;
        Self::initiate_with_ephemeral(id, local_idx, reserved, tai64n, e_priv)
    }

    /// Deterministic initiation constructor for unit tests / mock responder interop.
    pub fn initiate_with_ephemeral(
        id: &WgIdentity,
        local_idx: u32,
        reserved: [u8; 3],
        tai64n: &[u8; 12],
        e_priv: [u8; 32],
    ) -> Result<(Self, [u8; WG_INIT_SIZE])> {
        let mut e_priv = Zeroizing::new(e_priv);
        let e_pub = x25519_public(&e_priv);
        let Some(es) = x25519_dh(&e_priv, &id.peer_pub) else {
            bail!("degenerate X25519 ephemeral shared secret");
        };
        let es = Zeroizing::new(es);

        let mut out = [0u8; WG_INIT_SIZE];
        out[0] = 1;
        out[4..8].copy_from_slice(&local_idx.to_le_bytes());
        out[8..40].copy_from_slice(&e_pub);

        let c0 = Zeroizing::new(wg_kdf1(&id.c0, &e_pub));
        let h = blake2s256_pair(&id.h0, &e_pub);

        let (c1, k1) = wg_kdf2(&c0, &*es);
        drop(c0);
        drop(es);
        let c1 = Zeroizing::new(c1);
        let k1 = Zeroizing::new(k1);
        let zero_nonce = wg_nonce(0);
        aead_seal_nonce(&k1, &zero_nonce, &id.static_pub, &h, &mut out[40..88])?;
        drop(k1);
        let h = blake2s256_pair(&h, &out[40..88]);

        let (c2, k2) = wg_kdf2(&c1, &id.static_shared);
        drop(c1);
        let mut c2 = Zeroizing::new(c2);
        let k2 = Zeroizing::new(k2);
        aead_seal_nonce(&k2, &zero_nonce, tai64n, &h, &mut out[88..116])?;
        drop(k2);
        let h = blake2s256_pair(&h, &out[88..116]);

        let mac1 = blake2s128_mac(&id.mac1_key, &out[..116]);
        out[116..132].copy_from_slice(&mac1);
        // Reserved bytes written AFTER mac1 (WARP / warp-plus / c-core/warpscout semantics).
        out[1..4].copy_from_slice(&reserved);

        Ok((
            Self {
                local_idx,
                remote_idx: 0,
                e_priv: std::mem::take(&mut *e_priv),
                c: std::mem::take(&mut *c2),
                h,
                send_key: [0u8; 32],
                recv_key: [0u8; 32],
                send_ctr: 0,
                established: false,
            },
            out,
        ))
    }

    /// Consume a 92-byte WireGuard Message 2 (Handshake Response) and derive transport keys.
    pub fn consume_response(&mut self, id: &WgIdentity, raw_pkt: &[u8]) -> Result<()> {
        if self.established {
            bail!("WG handshake already completed");
        }
        if raw_pkt.len() != WG_RESP_SIZE || raw_pkt[0] != 2 {
            bail!("not a valid WG response frame");
        }
        let receiver = u32::from_le_bytes([raw_pkt[8], raw_pkt[9], raw_pkt[10], raw_pkt[11]]);
        if receiver != self.local_idx {
            bail!("WG response receiver index mismatch");
        }
        // Verify WireGuard Message 2 `mac1` before performing X25519 DH, normalizing
        // non-zero WARP `reserved` bytes [1..4] to zero before MAC calculation.
        let expected_mac1 = if raw_pkt[1..4] != [0, 0, 0] {
            let mut normalized = [0u8; 60];
            normalized.copy_from_slice(&raw_pkt[..60]);
            normalized[1..4].fill(0);
            blake2s128_mac(&id.local_mac1_key, &normalized)
        } else {
            blake2s128_mac(&id.local_mac1_key, &raw_pkt[..60])
        };
        if !ct_eq_16(&expected_mac1, &raw_pkt[60..76]) {
            bail!("WG response mac1 verification failed");
        }
        let sender = u32::from_le_bytes([raw_pkt[4], raw_pkt[5], raw_pkt[6], raw_pkt[7]]);
        let mut resp_e_pub = [0u8; 32];
        resp_e_pub.copy_from_slice(&raw_pkt[12..44]);

        let mut c = wg_kdf1(&self.c, &resp_e_pub);
        let mut h = blake2s256_pair(&self.h, &resp_e_pub);

        let Some(mut ee) = x25519_dh(&self.e_priv, &resp_e_pub) else {
            zeroize_bytes(&mut c);
            zeroize_bytes(&mut h);
            bail!("degenerate ee DH");
        };
        let next_c = wg_kdf1(&c, &ee);
        zeroize_bytes(&mut c);
        zeroize_bytes(&mut ee);
        c = next_c;

        let Some(mut se) = x25519_dh(&id.static_priv, &resp_e_pub) else {
            zeroize_bytes(&mut c);
            zeroize_bytes(&mut h);
            bail!("degenerate se DH");
        };
        let next_c = wg_kdf1(&c, &se);
        zeroize_bytes(&mut c);
        zeroize_bytes(&mut se);
        c = next_c;

        let (mut c_final, mut tau, mut k) = wg_kdf3(&c, &id.psk);
        zeroize_bytes(&mut c);
        let next_h = blake2s256_pair(&h, &tau);
        zeroize_bytes(&mut h);
        zeroize_bytes(&mut tau);
        h = next_h;

        let mut empty = [];
        let res = aead_open_nonce(&k, &wg_nonce(0), &raw_pkt[44..60], &h, &mut empty);
        zeroize_bytes(&mut k);
        zeroize_bytes(&mut h);
        if let Err(e) = res {
            zeroize_bytes(&mut c_final);
            return Err(e);
        }

        let (send_key, recv_key) = wg_kdf2(&c_final, &[]);
        zeroize_bytes(&mut c_final);
        self.remote_idx = sender;
        self.send_key = send_key;
        self.recv_key = recv_key;
        self.send_ctr = 0;
        self.established = true;
        zeroize_bytes(&mut self.e_priv);
        zeroize_bytes(&mut self.c);
        zeroize_bytes(&mut self.h);
        Ok(())
    }

    /// Encrypt an inner IPv4 packet into a WireGuard Message 4 (Transport Data) packet.
    /// Zero-pads payload to a multiple of 16 bytes (`<= WG_MAX_DATA_PLAIN`).
    pub fn encrypt_transport(
        &mut self,
        reserved: [u8; 3],
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.established {
            bail!("WG session not established");
        }
        let padded_len = plain.len().div_ceil(16) * 16;
        if padded_len > WG_MAX_DATA_PLAIN {
            bail!("WG transport payload exceeds {WG_MAX_DATA_PLAIN} bytes");
        }
        let mut padded = [0u8; WG_MAX_DATA_PLAIN];
        padded[..plain.len()].copy_from_slice(plain);

        let ctr = self.send_ctr;
        self.send_ctr = self.send_ctr.wrapping_add(1);

        out.resize(16 + padded_len + 16, 0);
        out[0] = 4;
        out[1..4].copy_from_slice(&reserved);
        out[4..8].copy_from_slice(&self.remote_idx.to_le_bytes());
        out[8..16].copy_from_slice(&ctr.to_le_bytes());
        aead_seal_nonce(
            &self.send_key,
            &wg_nonce(ctr),
            &padded[..padded_len],
            &[],
            &mut out[16..],
        )?;
        Ok(())
    }

    /// Decrypt a WireGuard Message 4 packet, writing inner bytes into `out` and returning plaintext len.
    pub fn decrypt_transport(&self, raw_pkt: &[u8], out: &mut [u8]) -> Result<usize> {
        if !self.established {
            bail!("WG session not established");
        }
        if raw_pkt.len() < WG_DATA_OVERHEAD || raw_pkt[0] != 4 {
            bail!("not a WG transport packet");
        }
        let receiver = u32::from_le_bytes([raw_pkt[4], raw_pkt[5], raw_pkt[6], raw_pkt[7]]);
        if receiver != self.local_idx {
            bail!("WG transport receiver index mismatch");
        }
        let ctr = u64::from_le_bytes([
            raw_pkt[8],
            raw_pkt[9],
            raw_pkt[10],
            raw_pkt[11],
            raw_pkt[12],
            raw_pkt[13],
            raw_pkt[14],
            raw_pkt[15],
        ]);
        aead_open_nonce(&self.recv_key, &wg_nonce(ctr), &raw_pkt[16..], &[], out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_low_order_x25519_public_key() {
        let priv_k = [0x42u8; 32];
        let zero_pub = [0u8; 32];
        assert!(x25519_dh(&priv_k, &zero_pub).is_none());
        assert!(WgIdentity::new(&priv_k, &zero_pub, &[0u8; 32]).is_err());
    }

    #[test]
    fn initiate_applies_reserved_after_mac1() {
        let priv_k = [0x11u8; 32];
        let peer_pub = x25519_public(&[0x22u8; 32]);
        let id = WgIdentity::new(&priv_k, &peer_pub, &[0u8; 32]).unwrap();
        let tai = Tai64nClock::new().now();
        let reserved = [0xAA, 0xBB, 0xCC];
        let (_, pkt) =
            WgHandshake::initiate_with_ephemeral(&id, 0x1234_5678, reserved, &tai, [0x33u8; 32])
                .unwrap();
        assert_eq!(&pkt[1..4], &reserved);

        let mut zeroed = pkt;
        zeroed[1..4].fill(0);
        let mac1_key = blake2s256_pair(WG_LABEL_MAC1, &peer_pub);
        let expected = blake2s128_mac(&mac1_key, &zeroed[..116]);
        assert_eq!(&pkt[116..132], &expected);
    }

    #[test]
    fn lenient_base64_and_hex_edge_cases() {
        assert_eq!(decode_base64_lenient("  AQID \n").unwrap(), vec![1, 2, 3]);
        assert_eq!(decode_base64_lenient("-_8").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(
            decode_hex_lenient("0Xde:ad be:ef", 16).unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(decode_hex_lenient("abc", 16).is_err());
        assert!(decode_hex_lenient("aabbcc", 2).is_err());
    }

    #[test]
    fn consume_response_verifies_mac1_with_reserved_and_rejects_reuse() {
        let client_priv = [0x11u8; 32];
        let server_priv = [0x22u8; 32];
        let server_pub = x25519_public(&server_priv);
        let psk = [0x33u8; 32];
        let id = WgIdentity::new(&client_priv, &server_pub, &psk).unwrap();
        let tai = Tai64nClock::new().now();
        let (mut hs, init_pkt) =
            WgHandshake::initiate_with_ephemeral(&id, 0x1122_3344, [0, 0, 0], &tai, [0x44u8; 32])
                .unwrap();

        // Build matching Message 2 as responder
        let mut e_pub = [0u8; 32];
        e_pub.copy_from_slice(&init_pkt[8..40]);
        let c0 = blake2s256(WG_CONSTRUCTION);
        let h0 = blake2s256_pair(&blake2s256_pair(&c0, WG_IDENTIFIER), &server_pub);
        let c = wg_kdf1(&c0, &e_pub);
        let h = blake2s256_pair(&h0, &e_pub);
        let es = x25519_dh(&server_priv, &e_pub).unwrap();
        let (c, _) = wg_kdf2(&c, &es);
        let h = blake2s256_pair(&h, &init_pkt[40..88]);
        let ss = x25519_dh(&server_priv, id.static_pub()).unwrap();
        let (c, _) = wg_kdf2(&c, &ss);
        let h = blake2s256_pair(&h, &init_pkt[88..116]);

        let resp_e_priv = [0x55u8; 32];
        let resp_e_pub = x25519_public(&resp_e_priv);
        let c = wg_kdf1(&c, &resp_e_pub);
        let h = blake2s256_pair(&h, &resp_e_pub);
        let ee = x25519_dh(&resp_e_priv, &e_pub).unwrap();
        let c = wg_kdf1(&c, &ee);
        let se = x25519_dh(&resp_e_priv, id.static_pub()).unwrap();
        let c = wg_kdf1(&c, &se);
        let (_, tau, k) = wg_kdf3(&c, &psk);
        let h = blake2s256_pair(&h, &tau);

        let mut resp = [0u8; WG_RESP_SIZE];
        resp[0] = 2;
        resp[4..8].copy_from_slice(&0x5566_7788u32.to_le_bytes());
        resp[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        resp[12..44].copy_from_slice(&resp_e_pub);
        aead_seal_nonce(&k, &wg_nonce(0), &[], &h, &mut resp[44..60]).unwrap();
        let mac1_client = blake2s256_pair(WG_LABEL_MAC1, id.static_pub());
        let m1 = blake2s128_mac(&mac1_client, &resp[..60]);
        resp[60..76].copy_from_slice(&m1);
        // Simulate WARP non-zero reserved bytes written after mac1
        resp[1..4].copy_from_slice(&[0xAA, 0xBB, 0xCC]);

        // Corrupted mac1 must be rejected BEFORE completing handshake
        let mut bad_mac = resp;
        bad_mac[60] ^= 0x01;
        let err = hs.consume_response(&id, &bad_mac).unwrap_err();
        assert!(err.to_string().contains("mac1"), "unexpected err: {err}");

        // Valid response with non-zero reserved succeeds
        hs.consume_response(&id, &resp).unwrap();

        // Second call on an already-established handshake must fail immediately
        let err2 = hs.consume_response(&id, &resp).unwrap_err();
        assert!(
            err2.to_string().contains("already completed"),
            "unexpected err2: {err2}"
        );
    }
}
