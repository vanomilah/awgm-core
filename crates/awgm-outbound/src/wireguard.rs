use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use blake2::digest::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use hmac::{Mac, SimpleHmac};
use ipnet::IpNet;
use portable_atomic::AtomicU64 as PortableAtomicU64;
use rand_core::OsRng;
use socket2::SockRef;
use subtle::ConstantTimeEq;
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use x25519_dalek::{PublicKey, StaticSecret};

use awgm_crypto::aead::AeadCipher;
use awgm_crypto::{decode_wg_key, random_bytes};
use awgm_proto::config::{
    EndpointConfig, UintRangeField, parse_ip_or_cidr, split_host_port_default,
};
use awgm_proto::{
    BoxFuture, EndpointSwapResult, EndpointSwapSpec, L3Channel, Outbound, PacketStream,
    ProxyStream, TargetAddr,
};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts};
use crate::ip_stack::{L3Dispatcher, L3Hub, VirtualIpConfig, VirtualIpStack};

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";

const MSG_INITIATION_TYPE: u32 = 1;
const MSG_RESPONSE_TYPE: u32 = 2;
const MSG_COOKIE_REPLY_TYPE: u32 = 3;
const MSG_TRANSPORT_TYPE: u32 = 4;

const MSG_INITIATION_SIZE: usize = 148;
const MSG_RESPONSE_SIZE: usize = 92;
const MSG_COOKIE_REPLY_SIZE: usize = 64;
const MSG_TRANSPORT_HEADER_SIZE: usize = 16;
const AEAD_TAG_SIZE: usize = 16;
const MSG_TRANSPORT_MIN_SIZE: usize = MSG_TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE;
const HEADER_CIPHER_NONCE_SIZE: usize = 12;

const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13) - 1;
const DEFAULT_REKEY_AFTER_TIME_SECS: u32 = 120;
const DEFAULT_REKEY_TIMEOUT_SECS: u32 = 5;
const DEFAULT_REJECT_AFTER_TIME_SECS: u32 = 180;
const DEFAULT_KEEPALIVE_TIMEOUT_SECS: u32 = 10;
const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 18;
const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
const DEFAULT_UDP_WINDOW: usize = 500;
const MAX_STAGED_PACKETS: usize = 128;
const PADDING_MULTIPLE: usize = 16;
const WG_BATCH_SIZE: usize = 64;
const WG_PARALLEL_MIN_BATCH: usize = 4;
const WG_CRYPTO_WORKER_STACK: usize = 128 * 1024;
const WG_UDP_SOCKBUF_BYTES: usize = 1024 * 1024;
const CSPRNG_BUF_LEN: usize = 4096;
/// Rekey ChaCha20 from its own keystream every 64 MiB (16,384 × 4 KiB refills),
/// keeping the 32-bit block counter orders of magnitude below wrap while doing
/// zero OS `getrandom()` syscalls on the packet hot path.
const CSPRNG_REKEY_REFILLS: u32 = 16_384;

type HmacBlake2s = SimpleHmac<Blake2s256>;

fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize().into()
}

fn blake2s256_pair(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn blake2s128_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("valid BLAKE2s-128 MAC key");
    blake2::digest::Update::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("valid HMAC-BLAKE2s key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let prk = hmac_blake2s(key, &[input]);
    hmac_blake2s(&prk, &[&[0x01]])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&prk, &[&[0x01]]);
    let t2 = hmac_blake2s(&prk, &[&t1, &[0x02]]);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let prk = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&prk, &[&[0x01]]);
    let t2 = hmac_blake2s(&prk, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(&prk, &[&t2, &[0x03]]);
    (t1, t2, t3)
}

fn initial_noise_state() -> ([u8; 32], [u8; 32]) {
    let ck = blake2s256(NOISE_CONSTRUCTION);
    let h = blake2s256_pair(&ck, WG_IDENTIFIER);
    (ck, h)
}

fn x25519_shared(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Result<[u8; 32]> {
    let sk = StaticSecret::from(*priv_bytes);
    let pk = PublicKey::from(*pub_bytes);
    let ss = sk.diffie_hellman(&pk).to_bytes();
    if bool::from(ss.ct_eq(&[0u8; 32])) {
        bail!("X25519 low-order point produced all-zero shared secret");
    }
    Ok(ss)
}

fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    let _ = random_bytes(&mut b);
    u32::from_le_bytes(b)
}

fn pick_range(r: UintRangeField) -> u32 {
    if r.min >= r.max {
        return r.min;
    }
    let span = u64::from(r.max) - u64::from(r.min) + 1;
    let offset = (u64::from(rand_u32()) % span) as u32;
    r.min.wrapping_add(offset)
}

fn rand_below(limit: usize) -> usize {
    if limit <= 1 {
        return 0;
    }
    (rand_u32() as usize) % limit
}

/// Fast userspace CSPRNG backed by ChaCha20 (seeded once from OS `getrandom`).
/// Eliminates per-packet `getrandom()` syscalls for AWG 3.x S4/HPK nonces, H4 ranges,
/// and content padding while keeping OS `OsRng` for Noise handshake ephemerals.
struct FastCsprng {
    cipher: ChaCha20,
    // Heap-allocated so async worker futures stay small on 128 KiB MIPS32 stacks.
    buf: Box<[u8; CSPRNG_BUF_LEN]>,
    pos: usize,
    refills: u32,
}

impl FastCsprng {
    fn new() -> Self {
        let mut seed = [0u8; 44];
        if random_bytes(&mut seed).is_err() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_le_bytes();
            seed[..16].copy_from_slice(&now);
        }
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        key.copy_from_slice(&seed[..32]);
        nonce.copy_from_slice(&seed[32..44]);
        let buf: Box<[u8; CSPRNG_BUF_LEN]> = vec![0u8; CSPRNG_BUF_LEN]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!());
        Self {
            cipher: ChaCha20::new((&key).into(), (&nonce).into()),
            buf,
            pos: CSPRNG_BUF_LEN,
            refills: 0,
        }
    }

    fn refill(&mut self) {
        if self.refills >= CSPRNG_REKEY_REFILLS {
            let mut seed = [0u8; 44];
            self.cipher.apply_keystream(&mut seed);
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            key.copy_from_slice(&seed[..32]);
            nonce.copy_from_slice(&seed[32..44]);
            self.cipher = ChaCha20::new((&key).into(), (&nonce).into());
            self.refills = 0;
        }
        self.buf.fill(0);
        self.cipher.apply_keystream(&mut self.buf[..]);
        self.pos = 0;
        self.refills += 1;
    }

    fn fill_bytes(&mut self, mut dst: &mut [u8]) {
        while !dst.is_empty() {
            if self.pos >= CSPRNG_BUF_LEN {
                self.refill();
            }
            let avail = CSPRNG_BUF_LEN - self.pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            dst = &mut dst[take..];
        }
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.pos + 4 > CSPRNG_BUF_LEN {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            return u32::from_le_bytes(b);
        }
        let p = self.pos;
        self.pos += 4;
        u32::from_le_bytes([
            self.buf[p],
            self.buf[p + 1],
            self.buf[p + 2],
            self.buf[p + 3],
        ])
    }

    #[inline]
    fn pick_range(&mut self, r: UintRangeField) -> u32 {
        if r.min >= r.max {
            return r.min;
        }
        let span = u64::from(r.max) - u64::from(r.min) + 1;
        let offset = (u64::from(self.next_u32()) % span) as u32;
        r.min.wrapping_add(offset)
    }

    #[inline]
    fn rand_below(&mut self, limit: usize) -> usize {
        if limit <= 1 {
            return 0;
        }
        (self.next_u32() as usize) % limit
    }
}

#[inline]
fn elapsed_sec_nonzero(start: Instant) -> u32 {
    (start.elapsed().as_secs().min(u64::from(u32::MAX - 1)) as u32) + 1
}

// ---- Strictly monotonic TAI64N timestamp generator ----

struct Tai64nClock {
    last_secs: u64,
    last_nanos: u32,
}

impl Tai64nClock {
    fn new() -> Self {
        Self {
            last_secs: 0,
            last_nanos: 0,
        }
    }

    fn now(&mut self) -> [u8; 12] {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = dur.as_secs().wrapping_add(0x4000_0000_0000_000a);
        let mut nanos = dur.subsec_nanos() & !0xff; // WireGuard truncates sub-256ns bits
        if secs < self.last_secs || (secs == self.last_secs && nanos <= self.last_nanos) {
            secs = self.last_secs;
            nanos = self.last_nanos.saturating_add(1);
            if nanos >= 1_000_000_000 {
                secs = secs.wrapping_add(1);
                nanos = 0;
            }
        }
        self.last_secs = secs;
        self.last_nanos = nanos;
        let mut out = [0u8; 12];
        out[..8].copy_from_slice(&secs.to_be_bytes());
        out[8..12].copy_from_slice(&nanos.to_be_bytes());
        out
    }
}

// ---- RFC 6479 2048-bit Anti-Replay Sliding Window ----

struct ReplayFilter {
    last: u64,
    ring: [u64; 64], // 64 * 64 = 4096 bits (> WINDOW_BITS + 64, preventing wrap aliasing)
}

impl ReplayFilter {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0u64; 64],
        }
    }

    fn validate_and_record(&mut self, counter: u64) -> bool {
        const WINDOW_BITS: u64 = 2048;
        const RING_WORDS: usize = 64;
        const RING_MASK: usize = RING_WORDS - 1;
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        // Keep block arithmetic in u64 so 32-bit MIPS/MIPSEL targets never truncate large jumps.
        let block = counter >> 6;
        let last_block = self.last >> 6;
        let bit = 1u64 << (counter & 63);

        if counter > self.last {
            let diff = block - last_block;
            if diff >= RING_WORDS as u64 {
                self.ring = [0u64; RING_WORDS];
            } else {
                for i in 1..=diff {
                    self.ring[(last_block.wrapping_add(i) as usize) & RING_MASK] = 0;
                }
            }
            self.ring[(block as usize) & RING_MASK] |= bit;
            self.last = counter;
            true
        } else {
            if self.last.saturating_sub(counter) >= WINDOW_BITS {
                return false;
            }
            let word = &mut self.ring[(block as usize) & RING_MASK];
            if (*word & bit) != 0 {
                return false;
            }
            *word |= bit;
            true
        }
    }
}

// ---- AWG 1.5–3.1 CPS (Custom Protocol Signature) I1..I5 Generator ----

#[derive(Debug, Clone)]
enum CpsTag {
    Bytes(Vec<u8>),
    Rand(usize),
    RandChars(usize),
    RandDigits(usize),
    Timestamp,
    Counter,
    WaitMs(u64),
    DataSize(usize),
}

#[derive(Debug, Clone)]
struct CpsChain {
    tags: Vec<CpsTag>,
}

impl CpsChain {
    fn parse(spec: &str) -> Result<Self> {
        const MAX_CPS_TAGS: usize = 256;
        let mut tags = Vec::new();
        let mut rem = spec;
        while let Some(start) = rem.find('<') {
            if tags.len() >= MAX_CPS_TAGS {
                bail!("AWG CPS chain exceeds max tag count ({MAX_CPS_TAGS})");
            }
            let after = &rem[start + 1..];
            let Some(end) = after.find('>') else {
                bail!("AWG CPS template missing '>'");
            };
            let inner = after[..end].trim();
            let mut parts = inner.split_whitespace();
            let Some(key) = parts.next() else {
                bail!("empty AWG CPS tag");
            };
            const MAX_CPS_TAG_BYTES: usize = 4096;
            const MAX_CPS_PACKET_BYTES: usize = 65_507;
            const MAX_CPS_WAIT_MS: u64 = 30_000;
            let val = parts.next().unwrap_or("");
            match key {
                "b" => {
                    let h = val
                        .strip_prefix("0x")
                        .or_else(|| val.strip_prefix("0X"))
                        .unwrap_or(val);
                    if h.len() > MAX_CPS_PACKET_BYTES * 2 {
                        bail!("AWG CPS <b> tag too large");
                    }
                    let bytes = hex::decode(h)
                        .map_err(|e| anyhow::anyhow!("invalid <b {val}> hex: {e}"))?;
                    tags.push(CpsTag::Bytes(bytes));
                }
                "r" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <r {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::Rand(n));
                }
                "rc" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <rc {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::RandChars(n));
                }
                "rd" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <rd {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::RandDigits(n));
                }
                "t" => tags.push(CpsTag::Timestamp),
                "c" => tags.push(CpsTag::Counter),
                "wt" => {
                    let ms: u64 = val.parse()?;
                    if ms > MAX_CPS_WAIT_MS {
                        bail!("AWG CPS <wt {ms}> exceeds limit ({MAX_CPS_WAIT_MS} ms)");
                    }
                    tags.push(CpsTag::WaitMs(ms));
                }
                "dz" => {
                    let n: usize = val.parse()?;
                    if n > MAX_CPS_TAG_BYTES {
                        bail!("AWG CPS <dz {n}> exceeds limit ({MAX_CPS_TAG_BYTES})");
                    }
                    tags.push(CpsTag::DataSize(n));
                }
                "d" | "ds" => {
                    // Empty data for I1..I5 init imitation packets (ObfuscatedLen(0) == 0)
                }
                other => bail!("unsupported AWG CPS tag '<{other}>'"),
            }
            rem = &after[end + 1..];
        }
        // Validate per-packet byte budget, total chain byte/packet budget, and cumulative wait budget.
        const MAX_CPS_CHAIN_BYTES: usize = 262_144;
        const MAX_CPS_PACKETS: usize = 64;
        let mut cur_pkt_bytes: usize = 0;
        let mut total_chain_bytes: usize = 0;
        let mut packet_count: usize = 0;
        let mut total_wait_ms: u64 = 0;
        for tag in &tags {
            match tag {
                CpsTag::WaitMs(ms) => {
                    if cur_pkt_bytes > 0 {
                        packet_count = packet_count.saturating_add(1);
                        cur_pkt_bytes = 0;
                    }
                    total_wait_ms = total_wait_ms.saturating_add(*ms);
                    if total_wait_ms > 30_000 {
                        bail!("AWG CPS cumulative <wt> exceeds 30000 ms");
                    }
                }
                CpsTag::Bytes(b) => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(b.len());
                    total_chain_bytes = total_chain_bytes.saturating_add(b.len());
                }
                CpsTag::Rand(n)
                | CpsTag::RandChars(n)
                | CpsTag::RandDigits(n)
                | CpsTag::DataSize(n) => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(*n);
                    total_chain_bytes = total_chain_bytes.saturating_add(*n);
                }
                CpsTag::Timestamp | CpsTag::Counter => {
                    cur_pkt_bytes = cur_pkt_bytes.saturating_add(4);
                    total_chain_bytes = total_chain_bytes.saturating_add(4);
                }
            }
            if cur_pkt_bytes > 65_507 {
                bail!("AWG CPS packet exceeds max UDP payload (65507 bytes)");
            }
            if total_chain_bytes > MAX_CPS_CHAIN_BYTES {
                bail!("AWG CPS chain exceeds max total size ({MAX_CPS_CHAIN_BYTES} bytes)");
            }
            if packet_count > MAX_CPS_PACKETS {
                bail!("AWG CPS chain exceeds max packet count ({MAX_CPS_PACKETS})");
            }
        }
        if cur_pkt_bytes > 0 && packet_count.saturating_add(1) > MAX_CPS_PACKETS {
            bail!("AWG CPS chain exceeds max packet count ({MAX_CPS_PACKETS})");
        }
        Ok(Self { tags })
    }

    /// Evaluates one `I_k` chain into a sequence of UDP packet bytes and optional `<wt N>` waits.
    fn materialize(&self, counter: &AtomicU32) -> Vec<CpsStep> {
        const CHARS52: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const DIGITS10: &[u8; 10] = b"0123456789";

        let mut steps = Vec::new();
        let mut cur = Vec::new();
        for tag in &self.tags {
            match tag {
                CpsTag::WaitMs(ms) => {
                    if !cur.is_empty() {
                        steps.push(CpsStep::SendPacket(std::mem::take(&mut cur)));
                    }
                    if *ms > 0 {
                        steps.push(CpsStep::Sleep(Duration::from_millis(*ms)));
                    }
                }
                CpsTag::Bytes(b) => cur.extend_from_slice(b),
                CpsTag::Rand(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                }
                CpsTag::RandChars(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                    for b in &mut cur[start..] {
                        *b = CHARS52[(*b as usize) % 52];
                    }
                }
                CpsTag::RandDigits(n) => {
                    let start = cur.len();
                    cur.resize(start + *n, 0);
                    let _ = random_bytes(&mut cur[start..]);
                    for b in &mut cur[start..] {
                        *b = DIGITS10[(*b as usize) % 10];
                    }
                }
                CpsTag::Timestamp => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    cur.extend_from_slice(&ts.to_be_bytes());
                }
                CpsTag::Counter => {
                    let c = counter.fetch_add(1, Ordering::Relaxed);
                    cur.extend_from_slice(&c.to_be_bytes());
                }
                CpsTag::DataSize(n) => {
                    cur.resize(cur.len() + *n, 0);
                }
            }
        }
        if !cur.is_empty() {
            steps.push(CpsStep::SendPacket(cur));
        }
        steps
    }
}

enum CpsStep {
    SendPacket(Vec<u8>),
    Sleep(Duration),
}

// ---- AWG 1.0–3.1 Device Obfuscation & Timing Configuration ----

#[derive(Debug, Clone)]
pub struct AwgObfConfig {
    pub jc: u32,
    pub jmin: usize,
    pub jmax: usize,
    pub s1: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub h1: UintRangeField,
    pub h2: UintRangeField,
    pub h3: UintRangeField,
    pub h4: UintRangeField,
    ipackets: Vec<CpsChain>,
    pub header_protection_key: Option<[u8; 32]>,
    pub content_padding_addition: UintRangeField,
    pub random_trailers: bool,
    pub disable_cookies: bool,
    pub rekey_after_time: UintRangeField,
    pub rekey_timeout: UintRangeField,
    pub reject_after_time: UintRangeField,
    pub keepalive_timeout: UintRangeField,
    pub max_handshake_attempts: UintRangeField,
    pub reserved: Option<[u8; 3]>,
}

impl Default for AwgObfConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: UintRangeField::single(MSG_INITIATION_TYPE),
            h2: UintRangeField::single(MSG_RESPONSE_TYPE),
            h3: UintRangeField::single(MSG_COOKIE_REPLY_TYPE),
            h4: UintRangeField::single(MSG_TRANSPORT_TYPE),
            ipackets: Vec::new(),
            header_protection_key: None,
            content_padding_addition: UintRangeField::single(0),
            random_trailers: false,
            disable_cookies: false,
            rekey_after_time: UintRangeField::single(DEFAULT_REKEY_AFTER_TIME_SECS),
            rekey_timeout: UintRangeField::single(DEFAULT_REKEY_TIMEOUT_SECS),
            reject_after_time: UintRangeField::single(DEFAULT_REJECT_AFTER_TIME_SECS),
            keepalive_timeout: UintRangeField::single(DEFAULT_KEEPALIVE_TIMEOUT_SECS),
            max_handshake_attempts: UintRangeField::single(DEFAULT_MAX_HANDSHAKE_ATTEMPTS),
            reserved: None,
        }
    }
}

#[derive(Clone, Copy)]
enum WgMsgKind {
    #[cfg(test)]
    Init,
    Response,
    Cookie,
    Transport,
}

impl AwgObfConfig {
    fn from_endpoint(ep: &EndpointConfig) -> Result<Self> {
        let mut cfg = Self {
            jc: ep.jc.unwrap_or(0),
            jmin: ep.jmin.unwrap_or(0) as usize,
            jmax: ep.jmax.unwrap_or(0) as usize,
            s1: ep.s1.unwrap_or(0) as usize,
            s2: ep.s2.unwrap_or(0) as usize,
            s3: ep.s3.unwrap_or(0) as usize,
            s4: ep.s4.unwrap_or(0) as usize,
            h1: ep
                .h1
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_INITIATION_TYPE)),
            h2: ep
                .h2
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_RESPONSE_TYPE)),
            h3: ep
                .h3
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_COOKIE_REPLY_TYPE)),
            h4: ep
                .h4
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(MSG_TRANSPORT_TYPE)),
            ipackets: Vec::new(),
            header_protection_key: None,
            content_padding_addition: ep
                .content_padding_addition
                .unwrap_or(UintRangeField::single(0)),
            random_trailers: ep.random_trailers,
            disable_cookies: ep.disable_cookies,
            rekey_after_time: ep
                .rekey_after_time
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REKEY_AFTER_TIME_SECS)),
            rekey_timeout: ep
                .rekey_timeout
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REKEY_TIMEOUT_SECS)),
            reject_after_time: ep
                .reject_after_time
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_REJECT_AFTER_TIME_SECS)),
            keepalive_timeout: ep
                .keepalive_timeout
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_KEEPALIVE_TIMEOUT_SECS)),
            max_handshake_attempts: ep
                .max_handshake_attempts
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(DEFAULT_MAX_HANDSHAKE_ATTEMPTS)),
            reserved: ep.reserved.map(|r| r.0),
        };
        if cfg.jc > 128 {
            bail!(
                "{} '{}' jc={} exceeds maximum allowed 128",
                ep.endpoint_type,
                ep.tag,
                cfg.jc
            );
        }
        if let Some(hpk_str) = ep
            .header_protection_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let key = decode_wg_key(hpk_str).with_context(|| {
                format!(
                    "{} '{}' invalid header_protection_key",
                    ep.endpoint_type, ep.tag
                )
            })?;
            if cfg.s1 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s2 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s3 < HEADER_CIPHER_NONCE_SIZE
                || cfg.s4 < HEADER_CIPHER_NONCE_SIZE
            {
                bail!(
                    "{} '{}': header_protection_key requires s1..s4 >= {HEADER_CIPHER_NONCE_SIZE}",
                    ep.endpoint_type,
                    ep.tag
                );
            }
            cfg.header_protection_key = Some(key);
        }
        for spec_opt in [&ep.i1, &ep.i2, &ep.i3, &ep.i4, &ep.i5] {
            if let Some(spec) = spec_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let chain = CpsChain::parse(spec)?;
                if !chain.tags.is_empty() {
                    cfg.ipackets.push(chain);
                }
            }
        }
        Ok(cfg)
    }

    fn pick_msg_type(
        &self,
        std_type: u32,
        range: UintRangeField,
        peer_reserved: Option<[u8; 3]>,
    ) -> u32 {
        let res = peer_reserved.or(self.reserved);
        if let Some([r0, r1, r2]) = res
            && range == UintRangeField::single(std_type)
        {
            return u32::from_le_bytes([std_type as u8, r0, r1, r2]);
        }
        pick_range(range)
    }

    fn pick_msg_type_with_rng(
        &self,
        std_type: u32,
        range: UintRangeField,
        peer_reserved: Option<[u8; 3]>,
        rng: &mut FastCsprng,
    ) -> u32 {
        let res = peer_reserved.or(self.reserved);
        if let Some([r0, r1, r2]) = res
            && range == UintRangeField::single(std_type)
        {
            return u32::from_le_bytes([std_type as u8, r0, r1, r2]);
        }
        rng.pick_range(range)
    }

    fn matches_msg_type(
        &self,
        std_type: u32,
        range: UintRangeField,
        raw: u32,
        has_reserved: bool,
    ) -> bool {
        if range.contains(raw) {
            return true;
        }
        if has_reserved && range == UintRangeField::single(std_type) {
            return (raw & 0xff) == std_type;
        }
        false
    }

    fn init_header_cipher(&self, pkt: &[u8]) -> Option<ChaCha20> {
        let hpk = self.header_protection_key.as_ref()?;
        if pkt.len() < HEADER_CIPHER_NONCE_SIZE {
            return None;
        }
        Some(ChaCha20::new(
            hpk.into(),
            pkt[..HEADER_CIPHER_NONCE_SIZE].into(),
        ))
    }

    fn probe_type(
        &self,
        pkt: &[u8],
        kind: WgMsgKind,
        type_hash: [u8; 4],
        has_reserved: bool,
    ) -> bool {
        let (padding, range, std_type, msg_size, is_transport) = match kind {
            #[cfg(test)]
            WgMsgKind::Init => (
                self.s1,
                self.h1,
                MSG_INITIATION_TYPE,
                MSG_INITIATION_SIZE,
                false,
            ),
            WgMsgKind::Response => (
                self.s2,
                self.h2,
                MSG_RESPONSE_TYPE,
                MSG_RESPONSE_SIZE,
                false,
            ),
            WgMsgKind::Cookie => (
                self.s3,
                self.h3,
                MSG_COOKIE_REPLY_TYPE,
                MSG_COOKIE_REPLY_SIZE,
                false,
            ),
            WgMsgKind::Transport => (
                self.s4,
                self.h4,
                MSG_TRANSPORT_TYPE,
                MSG_TRANSPORT_MIN_SIZE,
                true,
            ),
        };
        let size = pkt.len();
        let expected = padding + msg_size;
        let len_ok = if is_transport {
            size >= expected
        } else {
            size == expected || (self.random_trailers && size > expected)
        };
        if !len_ok || size < padding + 4 {
            return false;
        }
        let raw_bytes = [
            pkt[padding] ^ type_hash[0],
            pkt[padding + 1] ^ type_hash[1],
            pkt[padding + 2] ^ type_hash[2],
            pkt[padding + 3] ^ type_hash[3],
        ];
        let wire_type = u32::from_le_bytes(raw_bytes);
        self.matches_msg_type(std_type, range, wire_type, has_reserved)
    }

    /// Decrypts a fixed-size handshake/cookie candidate into `out` without mutating `raw`,
    /// so a failed MAC1/cookie match under `random_trailers = true` can cleanly fall through
    /// to transport decryption at offset `s4`.
    fn decrypt_fixed_copy(&self, raw: &[u8], padding: usize, out: &mut [u8]) {
        let msg_size = out.len();
        out.copy_from_slice(&raw[padding..padding + msg_size]);
        if let Some(mut cip) = self.init_header_cipher(raw) {
            cip.apply_keystream(out);
        }
    }

    /// Exact port of `amneziawg-go` `DeterminePacketTypeAndPadding` (`device/receive.go:605-659`).
    #[cfg(test)]
    fn classify_incoming(
        &self,
        pkt: &[u8],
        type_hash: [u8; 4],
        has_reserved: bool,
    ) -> Option<(usize, u32, usize)> {
        if self.probe_type(pkt, WgMsgKind::Init, type_hash, has_reserved) {
            Some((MSG_INITIATION_SIZE, MSG_INITIATION_TYPE, self.s1))
        } else if self.probe_type(pkt, WgMsgKind::Response, type_hash, has_reserved) {
            Some((MSG_RESPONSE_SIZE, MSG_RESPONSE_TYPE, self.s2))
        } else if self.probe_type(pkt, WgMsgKind::Cookie, type_hash, has_reserved) {
            Some((MSG_COOKIE_REPLY_SIZE, MSG_COOKIE_REPLY_TYPE, self.s3))
        } else if self.probe_type(pkt, WgMsgKind::Transport, type_hash, has_reserved) {
            Some((MSG_TRANSPORT_MIN_SIZE, MSG_TRANSPORT_TYPE, self.s4))
        } else {
            None
        }
    }

    fn build_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.jc as usize);
        let span = self.jmax.saturating_sub(self.jmin);
        for _ in 0..self.jc {
            let len = if span > 0 {
                self.jmin + rand_below(span)
            } else {
                self.jmin
            };
            let mut buf = vec![0u8; len];
            let _ = random_bytes(&mut buf);
            out.push(buf);
        }
        out
    }

    fn handshake_trailer_len(&self, packet_size: usize, udp_window: usize) -> usize {
        if !self.random_trailers || udp_window <= packet_size {
            return 0;
        }
        rand_below(udp_window - packet_size)
    }

    fn transport_padding_len_with_rng(
        &self,
        plaintext_len: usize,
        mtu: usize,
        udp_window: usize,
        rng: &mut FastCsprng,
    ) -> usize {
        let pkt_size = plaintext_len + MSG_TRANSPORT_MIN_SIZE + self.s4;
        if !self.content_padding_addition.is_zero() {
            if udp_window <= pkt_size {
                return 0;
            }
            let add = rng.pick_range(self.content_padding_addition) as usize;
            return add.min(udp_window - pkt_size);
        }
        if self.random_trailers {
            if udp_window <= pkt_size {
                return 0;
            }
            return rng.rand_below(udp_window - pkt_size);
        }
        wg_calculate_padding_size(plaintext_len, mtu)
    }
}

fn wg_calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if padded > mtu {
        padded = mtu;
    }
    padded.saturating_sub(last_unit)
}

// ---- Peer State & Symmetric Session Keypairs ----

#[derive(Debug, Clone)]
struct PeerConfig {
    endpoint_target: TargetAddr,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    allowed_ips: Vec<IpNet>,
    persistent_keepalive: UintRangeField,
    reserved: Option<[u8; 3]>,
}

struct PendingHandshake {
    local_index: u32,
    local_ephemeral: [u8; 32],
    chain_key: [u8; 32],
    hash: [u8; 32],
    last_mac1: [u8; 16],
}

struct SessionKeypair {
    local_index: u32,
    remote_index: u32,
    send_cipher: AeadCipher,
    recv_cipher: AeadCipher,
    send_nonce: PortableAtomicU64,
    replay: StdMutex<ReplayFilter>,
    created: Instant,
    rekey_after: Duration,
    reject_after: Duration,
    rekey_triggered: AtomicBool,
    rekey_notified: AtomicBool,
    rekey_needed: AtomicBool,
}

impl SessionKeypair {
    #[inline]
    fn is_expired(&self) -> bool {
        self.send_nonce.load(Ordering::Relaxed) >= REJECT_AFTER_MESSAGES
            || self.created.elapsed() >= self.reject_after
    }

    #[inline]
    fn should_rekey(&self) -> bool {
        !self.rekey_triggered.load(Ordering::Relaxed)
            && (self.send_nonce.load(Ordering::Relaxed) >= REKEY_AFTER_MESSAGES
                || self.created.elapsed() >= self.rekey_after)
    }

    #[inline]
    fn next_send_nonce(&self) -> Option<u64> {
        if self.created.elapsed() >= self.reject_after {
            return None;
        }
        self.send_nonce
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < REJECT_AFTER_MESSAGES).then_some(n + 1)
            })
            .ok()
    }
}

/// Lock-free per-peer hot-path telemetry shared across TX, RX, and Control tasks.
struct PeerActivity {
    udp_window: AtomicUsize,
    last_any_sent_sec: AtomicU32,
    needs_passive_ka: AtomicBool,
}

impl PeerActivity {
    fn new() -> Self {
        Self {
            udp_window: AtomicUsize::new(DEFAULT_UDP_WINDOW),
            last_any_sent_sec: AtomicU32::new(0),
            needs_passive_ka: AtomicBool::new(false),
        }
    }

    #[inline]
    fn observe_udp_window(&self, obs: usize) -> usize {
        let cur = self.udp_window.load(Ordering::Relaxed);
        if obs > cur {
            self.udp_window.fetch_max(obs, Ordering::Relaxed).max(obs)
        } else {
            cur
        }
    }

    #[inline]
    fn note_sent(&self, now_sec: u32) {
        if self.last_any_sent_sec.load(Ordering::Relaxed) != now_sec {
            self.last_any_sent_sec.store(now_sec, Ordering::Relaxed);
        }
        if self.needs_passive_ka.load(Ordering::Relaxed) {
            self.needs_passive_ka.store(false, Ordering::Relaxed);
        }
    }

    #[inline]
    fn note_recv(&self, arm_passive_ka: bool) {
        if arm_passive_ka && !self.needs_passive_ka.load(Ordering::Relaxed) {
            self.needs_passive_ka.store(true, Ordering::Relaxed);
        }
    }
}

struct PeerState {
    cfg: PeerConfig,
    precomputed_ss: [u8; 32],
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    resolved_addrs: Vec<SocketAddr>,
    addr_idx: usize,
    dns_in_flight: bool,
    rehandshake_on_dns: bool,
    next_dns_retry: Option<Instant>,
    dns_backoff: Duration,
    pending_hs: Option<PendingHandshake>,
    current: Option<Arc<SessionKeypair>>,
    previous: Option<Arc<SessionKeypair>>,
    cookie: Option<([u8; 16], Instant)>,
    staged: VecDeque<Vec<u8>>,
    activity: Arc<PeerActivity>,
    last_hs_sent: Option<Instant>,
    hs_retry_delay: Duration,
    hs_attempts: u32,
    max_hs_attempts: u32,
    keepalive_deadline: Option<Instant>,
    passive_ka_interval_secs: u64,
    next_persistent_keepalive: Option<Instant>,
    persistent_ka_interval_secs: u64,
}

impl PeerState {
    fn new(local_priv: &[u8; 32], cfg: PeerConfig, obf: &AwgObfConfig) -> Result<Self> {
        let precomputed_ss = x25519_shared(local_priv, &cfg.public_key)?;
        let mac1_key = blake2s256_pair(WG_LABEL_MAC1, &cfg.public_key);
        let cookie_key = blake2s256_pair(WG_LABEL_COOKIE, &cfg.public_key);
        let (next_persistent_keepalive, persistent_ka_interval_secs) =
            if !cfg.persistent_keepalive.is_zero() {
                (
                    Some(Instant::now()),
                    u64::from(pick_range(cfg.persistent_keepalive).max(1)),
                )
            } else {
                (None, 0)
            };
        let initial_addrs = match &cfg.endpoint_target {
            TargetAddr::Ip(sa) => vec![*sa],
            TargetAddr::Domain(h, p) => h
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
                .map(|ip| vec![SocketAddr::new(ip, *p)])
                .unwrap_or_default(),
        };
        Ok(Self {
            cfg,
            precomputed_ss,
            mac1_key,
            cookie_key,
            resolved_addrs: initial_addrs,
            addr_idx: 0,
            dns_in_flight: false,
            rehandshake_on_dns: false,
            next_dns_retry: None,
            dns_backoff: Duration::from_secs(1),
            pending_hs: None,
            current: None,
            previous: None,
            cookie: None,
            staged: VecDeque::with_capacity(32),
            activity: Arc::new(PeerActivity::new()),
            last_hs_sent: None,
            hs_retry_delay: Duration::from_secs(u64::from(pick_range(obf.rekey_timeout).max(1))),
            hs_attempts: 0,
            max_hs_attempts: pick_range(obf.max_handshake_attempts).max(1),
            keepalive_deadline: None,
            passive_ka_interval_secs: 0,
            next_persistent_keepalive,
            persistent_ka_interval_secs,
        })
    }

    fn current_addr(&self, udp: &UdpPair) -> Option<SocketAddr> {
        if self.resolved_addrs.is_empty() {
            return None;
        }
        for offset in 0..self.resolved_addrs.len() {
            let idx = (self.addr_idx + offset) % self.resolved_addrs.len();
            let sa = self.resolved_addrs[idx];
            if udp.supports_addr(sa) {
                return Some(sa);
            }
        }
        None
    }

    fn set_active_addr(&mut self, addr: SocketAddr) {
        if let Some(pos) = self.resolved_addrs.iter().position(|&a| a == addr) {
            self.addr_idx = pos;
        } else {
            self.resolved_addrs.insert(0, addr);
            self.addr_idx = 0;
        }
    }

    fn rotate_addr(&mut self) {
        if self.resolved_addrs.len() > 1 {
            self.addr_idx = (self.addr_idx + 1) % self.resolved_addrs.len();
        }
    }

    fn active_cookie(&self, disable_cookies: bool) -> Option<[u8; 16]> {
        if disable_cookies {
            return None;
        }
        self.cookie
            .and_then(|(c, ts)| (ts.elapsed() < COOKIE_LIFETIME).then_some(c))
    }

    fn needs_handshake(&self) -> bool {
        match &self.current {
            None => true,
            Some(kp) => kp.is_expired(),
        }
    }

    fn should_rekey(&self) -> bool {
        self.current.as_ref().is_some_and(|kp| kp.should_rekey())
    }

    fn rekey_requested(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|kp| kp.should_rekey() && kp.rekey_needed.load(Ordering::Relaxed))
    }

    fn build_handshake_initiation(
        &mut self,
        local_pub: &[u8; 32],
        clock: &mut Tai64nClock,
        obf: &AwgObfConfig,
    ) -> Result<Vec<u8>> {
        let (mut ck, mut hash) = initial_noise_state();
        hash = blake2s256_pair(&hash, &self.cfg.public_key);

        let e_priv = StaticSecret::random_from_rng(OsRng);
        let e_pub = PublicKey::from(&e_priv).to_bytes();
        let e_priv_bytes = e_priv.to_bytes();

        ck = kdf1(&ck, &e_pub);
        hash = blake2s256_pair(&hash, &e_pub);

        let ss_ephem = x25519_shared(&e_priv_bytes, &self.cfg.public_key)?;
        let (ck_next, k1) = kdf2(&ck, &ss_ephem);
        ck = ck_next;

        let mut enc_static = [0u8; 48];
        enc_static[..32].copy_from_slice(local_pub);
        let tag1 = AeadCipher::new_chacha20_poly1305(&k1)
            .seal_in_place_detached(&[0u8; 12], &hash, &mut enc_static[..32])
            .map_err(|_| anyhow::anyhow!("WG initiation static encrypt failed"))?;
        enc_static[32..48].copy_from_slice(&tag1);
        hash = blake2s256_pair(&hash, &enc_static);

        let (ck_next, k2) = kdf2(&ck, &self.precomputed_ss);
        ck = ck_next;

        let ts = clock.now();
        let mut enc_ts = [0u8; 28];
        enc_ts[..12].copy_from_slice(&ts);
        let tag2 = AeadCipher::new_chacha20_poly1305(&k2)
            .seal_in_place_detached(&[0u8; 12], &hash, &mut enc_ts[..12])
            .map_err(|_| anyhow::anyhow!("WG initiation timestamp encrypt failed"))?;
        enc_ts[12..28].copy_from_slice(&tag2);
        hash = blake2s256_pair(&hash, &enc_ts);

        let mut local_index = rand_u32();
        if local_index == 0 {
            local_index = 1;
        }
        let warp_reserved = if obf.h1 == UintRangeField::single(MSG_INITIATION_TYPE) {
            self.cfg.reserved.or(obf.reserved)
        } else {
            None
        };
        let msg_type = if warp_reserved.is_some() {
            MSG_INITIATION_TYPE
        } else {
            obf.pick_msg_type(MSG_INITIATION_TYPE, obf.h1, self.cfg.reserved)
        };

        let trailer_len = obf.handshake_trailer_len(
            obf.s1 + MSG_INITIATION_SIZE,
            self.activity.udp_window.load(Ordering::Relaxed),
        );
        let mut wire = vec![0u8; obf.s1 + MSG_INITIATION_SIZE + trailer_len];
        if obf.s1 > 0 {
            random_bytes(&mut wire[..obf.s1])?;
        }
        let msg = &mut wire[obf.s1..obf.s1 + MSG_INITIATION_SIZE];
        msg[0..4].copy_from_slice(&msg_type.to_le_bytes());
        msg[4..8].copy_from_slice(&local_index.to_le_bytes());
        msg[8..40].copy_from_slice(&e_pub);
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);

        let mac1 = blake2s128_mac(&self.mac1_key, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);
        if let Some(cookie) = self.active_cookie(obf.disable_cookies) {
            let mac2 = blake2s128_mac(&cookie, &msg[..132]);
            msg[132..148].copy_from_slice(&mac2);
        } else {
            msg[132..148].fill(0);
        }
        // Cloudflare WARP overlays its 3-byte client_id onto bytes [1..4] AFTER MAC1/MAC2
        // (Cloudflare's edge zeroes bytes [1..4] before verifying standard WireGuard MACs).
        if let Some(res) = warp_reserved {
            msg[1..4].copy_from_slice(&res);
        }

        if let Some(mut cip) = obf.init_header_cipher(&wire) {
            cip.apply_keystream(&mut wire[obf.s1..obf.s1 + MSG_INITIATION_SIZE]);
        }
        if trailer_len > 0 {
            random_bytes(&mut wire[obf.s1 + MSG_INITIATION_SIZE..])?;
        }

        self.pending_hs = Some(PendingHandshake {
            local_index,
            local_ephemeral: e_priv_bytes,
            chain_key: ck,
            hash,
            last_mac1: mac1,
        });
        self.last_hs_sent = Some(Instant::now());
        let base_retry = u64::from(pick_range(obf.rekey_timeout).max(1)) * 1000;
        let jitter = u64::from(rand_u32() % 334);
        self.hs_retry_delay = Duration::from_millis(base_retry + jitter);

        Ok(wire)
    }

    fn consume_handshake_response(
        &mut self,
        local_priv: &[u8; 32],
        local_mac1_key: &[u8; 32],
        msg: &[u8],
        obf: &AwgObfConfig,
    ) -> bool {
        if msg.len() != MSG_RESPONSE_SIZE {
            return false;
        }
        let expected_mac1 = if obf.h2 == UintRangeField::single(MSG_RESPONSE_TYPE)
            && self.cfg.reserved.or(obf.reserved).is_some()
            && msg[1..4] != [0, 0, 0]
        {
            let mut normalized = [0u8; 60];
            normalized.copy_from_slice(&msg[..60]);
            normalized[1..4].fill(0);
            blake2s128_mac(local_mac1_key, &normalized)
        } else {
            blake2s128_mac(local_mac1_key, &msg[..60])
        };
        if !bool::from(expected_mac1.ct_eq(&msg[60..76])) {
            return false;
        }
        let sender_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let receiver_index = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);

        let Some(hs) = self.pending_hs.as_ref() else {
            return false;
        };
        if hs.local_index != receiver_index {
            return false;
        }

        let mut remote_ephem = [0u8; 32];
        remote_ephem.copy_from_slice(&msg[12..44]);
        let mut enc_nothing = [0u8; 16];
        enc_nothing.copy_from_slice(&msg[44..60]);

        let mut hash = blake2s256_pair(&hs.hash, &remote_ephem);
        let mut ck = kdf1(&hs.chain_key, &remote_ephem);

        let Ok(ss_ee) = x25519_shared(&hs.local_ephemeral, &remote_ephem) else {
            return false;
        };
        ck = kdf1(&ck, &ss_ee);

        let Ok(ss_se) = x25519_shared(local_priv, &remote_ephem) else {
            return false;
        };
        ck = kdf1(&ck, &ss_se);

        let (ck_next, tau, key) = kdf3(&ck, &self.cfg.preshared_key);
        ck = ck_next;
        hash = blake2s256_pair(&hash, &tau);

        let mut empty = [];
        if AeadCipher::new_chacha20_poly1305(&key)
            .open_in_place_detached(&[0u8; 12], &hash, &mut empty, &enc_nothing)
            .is_err()
        {
            return false;
        }

        let (send_key, recv_key) = kdf2(&ck, &[]);
        let rekey_secs = u64::from(pick_range(obf.rekey_after_time).max(5));
        let reject_secs =
            u64::from(pick_range(obf.reject_after_time)).max(rekey_secs.saturating_add(10));

        let kp = Arc::new(SessionKeypair {
            local_index: hs.local_index,
            remote_index: sender_index,
            send_cipher: AeadCipher::new_chacha20_poly1305(&send_key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&recv_key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(rekey_secs),
            reject_after: Duration::from_secs(reject_secs),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        self.previous = self.current.take();
        self.current = Some(kp);
        self.pending_hs = None;
        self.hs_attempts = 0;
        self.next_dns_retry = None;
        true
    }

    fn consume_cookie_reply(&mut self, msg: &[u8], disable_cookies: bool) -> bool {
        if disable_cookies || msg.len() != MSG_COOKIE_REPLY_SIZE {
            return false;
        }
        let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let Some(hs) = self.pending_hs.as_ref() else {
            return false;
        };
        if hs.local_index != receiver_index {
            return false;
        }
        let mut nonce24 = [0u8; 24];
        nonce24.copy_from_slice(&msg[8..32]);
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&msg[32..48]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&msg[48..64]);

        if XChaCha20Poly1305::new((&self.cookie_key).into())
            .decrypt_in_place_detached((&nonce24).into(), &hs.last_mac1, &mut buf, (&tag).into())
            .is_err()
        {
            return false;
        }
        self.cookie = Some((buf, Instant::now()));
        true
    }

    fn encrypt_transport_with_rng(
        &mut self,
        plaintext: &[u8],
        mtu: usize,
        obf: &AwgObfConfig,
        rng: &mut FastCsprng,
        now_sec: u32,
    ) -> Result<Option<Vec<u8>>> {
        let Some(kp) = self.current.as_ref() else {
            return Ok(None);
        };
        let mut wire = Vec::with_capacity(
            obf.s4 + MSG_TRANSPORT_HEADER_SIZE + plaintext.len() + PADDING_MULTIPLE + AEAD_TAG_SIZE,
        );
        if !encrypt_transport_into(
            kp,
            plaintext,
            self.cfg.reserved,
            &self.activity,
            mtu,
            obf,
            rng,
            &mut wire,
        )? {
            return Ok(None);
        }
        self.activity.note_sent(now_sec);
        self.keepalive_deadline = None;
        if !self.cfg.persistent_keepalive.is_zero() {
            let secs = u64::from(rng.pick_range(self.cfg.persistent_keepalive).max(1));
            self.persistent_ka_interval_secs = secs;
            self.next_persistent_keepalive = Some(Instant::now() + Duration::from_secs(secs));
        }
        Ok(Some(wire))
    }
}

/// Zero-allocation transport packet encryption into a caller-provided reusable buffer `wire`.
/// Uses `FastCsprng` for AWG 3.x S4/HPK nonces, H4 range, and content padding (zero OS syscalls).
#[allow(clippy::too_many_arguments)]
fn encrypt_transport_into(
    kp: &SessionKeypair,
    plaintext: &[u8],
    peer_reserved: Option<[u8; 3]>,
    activity: &PeerActivity,
    mtu: usize,
    obf: &AwgObfConfig,
    rng: &mut FastCsprng,
    wire: &mut Vec<u8>,
) -> Result<bool> {
    let Some(nonce_val) = kp.next_send_nonce() else {
        return Ok(false);
    };

    let obs_window = obf.s4 + MSG_TRANSPORT_MIN_SIZE + plaintext.len();
    let udp_window = activity.observe_udp_window(obs_window);
    let pad_len = obf.transport_padding_len_with_rng(plaintext.len(), mtu, udp_window, rng);
    let padded_plain_len = plaintext.len() + pad_len;
    let total_len = obf.s4 + MSG_TRANSPORT_HEADER_SIZE + padded_plain_len + AEAD_TAG_SIZE;

    wire.clear();
    wire.resize(total_len, 0);
    if obf.s4 > 0 {
        rng.fill_bytes(&mut wire[..obf.s4]);
    }
    let msg_type = obf.pick_msg_type_with_rng(MSG_TRANSPORT_TYPE, obf.h4, peer_reserved, rng);
    let hdr_start = obf.s4;
    let hdr_end = hdr_start + MSG_TRANSPORT_HEADER_SIZE;
    wire[hdr_start..hdr_start + 4].copy_from_slice(&msg_type.to_le_bytes());
    wire[hdr_start + 4..hdr_start + 8].copy_from_slice(&kp.remote_index.to_le_bytes());
    wire[hdr_start + 8..hdr_start + 16].copy_from_slice(&nonce_val.to_le_bytes());

    let content_start = hdr_end;
    let content_end = content_start + padded_plain_len;
    wire[content_start..content_start + plaintext.len()].copy_from_slice(plaintext);

    let mut aead_nonce = [0u8; 12];
    aead_nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
    let tag = kp
        .send_cipher
        .seal_in_place_detached(&aead_nonce, &[], &mut wire[content_start..content_end])
        .map_err(|_| anyhow::anyhow!("WG transport encrypt failed"))?;
    wire[content_end..content_end + AEAD_TAG_SIZE].copy_from_slice(&tag);

    if let Some(mut cip) = obf.init_header_cipher(wire) {
        cip.apply_keystream(&mut wire[hdr_start..hdr_end]);
    }
    Ok(true)
}

fn decrypt_transport_with_entry(
    peer: &PeerFastEntry,
    msg: &mut [u8],
    padding: usize,
) -> Option<(Option<Vec<u8>>, bool)> {
    if msg.len() < MSG_TRANSPORT_MIN_SIZE {
        return None;
    }
    let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
    let counter = u64::from_le_bytes([
        msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
    ]);
    let (kp, is_current) = if let Some(cur) = peer.current.as_ref()
        && cur.local_index == receiver_index
    {
        (cur, true)
    } else if let Some(prev) = peer.previous.as_ref()
        && prev.local_index == receiver_index
    {
        (prev, false)
    } else {
        return None;
    };

    if kp.created.elapsed() >= kp.reject_after {
        return None;
    }

    let content_end = msg.len() - AEAD_TAG_SIZE;
    let mut tag = [0u8; AEAD_TAG_SIZE];
    tag.copy_from_slice(&msg[content_end..]);
    let mut aead_nonce = [0u8; 12];
    aead_nonce[4..12].copy_from_slice(&counter.to_le_bytes());

    if kp
        .recv_cipher
        .open_in_place_detached(
            &aead_nonce,
            &[],
            &mut msg[MSG_TRANSPORT_HEADER_SIZE..content_end],
            &tag,
        )
        .is_err()
    {
        return None;
    }
    {
        let mut replay = kp.replay.lock().unwrap_or_else(|e| e.into_inner());
        if !replay.validate_and_record(counter) {
            return None;
        }
    }

    let plain = &msg[MSG_TRANSPORT_HEADER_SIZE..content_end];
    let obs_window = padding + MSG_TRANSPORT_MIN_SIZE + plain.len();
    peer.activity.observe_udp_window(obs_window);

    let need_rekey = if is_current && kp.should_rekey() {
        kp.rekey_needed.store(true, Ordering::Relaxed);
        !kp.rekey_notified.swap(true, Ordering::Relaxed)
    } else {
        false
    };

    if plain.is_empty() || plain[0] == 0 {
        peer.activity.note_recv(false);
        return Some((None, need_rekey));
    }

    // Trim IPv4/IPv6 packet to exact IP length (stripping WG/AWG trailing zero padding)
    // and enforce peer AllowedIPs source filter.
    let (trimmed, src_ip) = match plain[0] >> 4 {
        4 => {
            if plain.len() < 20 {
                peer.activity.note_recv(false);
                return Some((None, need_rekey));
            }
            let total_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
            if total_len < 20 || total_len > plain.len() {
                peer.activity.note_recv(false);
                return Some((None, need_rekey));
            }
            let src = IpAddr::V4(Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]));
            (&plain[..total_len], src)
        }
        6 => {
            if plain.len() < 40 {
                peer.activity.note_recv(false);
                return Some((None, need_rekey));
            }
            let payload_len = u16::from_be_bytes([plain[4], plain[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > plain.len() {
                peer.activity.note_recv(false);
                return Some((None, need_rekey));
            }
            let mut src_b = [0u8; 16];
            src_b.copy_from_slice(&plain[8..24]);
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            (&plain[..total_len], src)
        }
        _ => {
            peer.activity.note_recv(false);
            return Some((None, need_rekey));
        }
    };

    if peer.matches_allowed_ip(src_ip).is_none() {
        peer.activity.note_recv(false);
        return Some((None, need_rekey));
    }

    peer.activity.note_recv(true);
    Some((Some(trimmed.to_vec()), need_rekey))
}

// ---- WireGuard / AmneziaWG Outbound ----

struct WgRuntime {
    stack: Arc<VirtualIpStack>,
    l3_hub: Arc<L3Hub>,
    _engine_guard: EngineAbortGuard,
}

struct EngineAbortGuard([tokio::task::JoinHandle<()>; 3]);

impl Drop for EngineAbortGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Pure-Rust WireGuard + AmneziaWG (1.0 / 1.5 / 2.0 / 3.0 / 3.1) userspace outbound/endpoint.
pub struct WireGuardOutbound {
    tag: String,
    kind: &'static str,
    local_priv: [u8; 32],
    local_pub: [u8; 32],
    ip_cfg: VirtualIpConfig,
    obf: AwgObfConfig,
    peers: Arc<StdRwLock<Vec<PeerConfig>>>,
    dial_opts: DialOptions,
    net_epoch: Arc<AtomicU32>,
    swap_epoch: Arc<AtomicU32>,
    net_change: Arc<Notify>,
    runtime: Mutex<Option<Arc<WgRuntime>>>,
}

impl WireGuardOutbound {
    pub fn from_endpoint(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<Self> {
        if dial_opts.detour.is_some() {
            bail!(
                "{} '{}' does not support detour (raw UDP tunnel)",
                ep.endpoint_type,
                ep.tag
            );
        }
        let kind: &'static str = if ep.endpoint_type == "awg" {
            "AmneziaWG"
        } else {
            "WireGuard"
        };

        let pk_str = ep.private_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!("{} '{}' missing private_key", ep.endpoint_type, ep.tag)
        })?;
        let local_priv = decode_wg_key(pk_str)
            .with_context(|| format!("{} '{}' invalid private_key", ep.endpoint_type, ep.tag))?;
        let local_pub = PublicKey::from(&StaticSecret::from(local_priv)).to_bytes();

        let mut local_v4 = None;
        let mut local_v6 = None;
        for a in &ep.address.0 {
            let (ip, pfx) = parse_ip_or_cidr(a)?;
            match ip {
                IpAddr::V4(v4) if local_v4.is_none() => local_v4 = Some((v4, pfx)),
                IpAddr::V6(v6) if local_v6.is_none() => local_v6 = Some((v6, pfx)),
                _ => {}
            }
        }
        if local_v4.is_none() && local_v6.is_none() {
            bail!(
                "{} '{}' requires at least one valid IPv4 or IPv6 local address",
                ep.endpoint_type,
                ep.tag
            );
        }

        let mtu = ep.mtu.unwrap_or(1408).clamp(576, 9000) as usize;
        let obf = AwgObfConfig::from_endpoint(ep)?;

        let mut peers = Vec::new();
        if ep.peers.is_empty() {
            let host = ep
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("{} '{}' missing server/peers", ep.endpoint_type, ep.tag)
                })?;
            let port = ep.server_port.filter(|&p| p != 0).ok_or_else(|| {
                anyhow::anyhow!("{} '{}' missing server_port", ep.endpoint_type, ep.tag)
            })?;
            let peer_pk_str = ep.peer_public_key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("{} '{}' missing peer_public_key", ep.endpoint_type, ep.tag)
            })?;
            let public_key = decode_wg_key(peer_pk_str)?;
            let preshared_key = match ep
                .pre_shared_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(s) => decode_wg_key(s)?,
                None => [0u8; 32],
            };
            peers.push(PeerConfig {
                endpoint_target: TargetAddr::from_host_port(host, port),
                public_key,
                preshared_key,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: ep.reserved.map(|r| r.0),
            });
        } else {
            for (idx, p) in ep.peers.iter().enumerate() {
                let public_key = decode_wg_key(&p.public_key).with_context(|| {
                    format!(
                        "{} '{}' peers[{idx}] invalid public_key",
                        ep.endpoint_type, ep.tag
                    )
                })?;
                let preshared_key = match p
                    .preshared_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(s) => decode_wg_key(s).with_context(|| {
                        format!(
                            "{} '{}' peers[{idx}] invalid preshared_key",
                            ep.endpoint_type, ep.tag
                        )
                    })?,
                    None => [0u8; 32],
                };
                let (host, port) = if let Some(addr) = p
                    .address
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && let Some(port) = p.port.filter(|&port| port != 0)
                {
                    (addr.to_string(), port)
                } else if let Some(raw_ep) = p
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    split_host_port_default(raw_ep, p.port.unwrap_or(0))?
                } else {
                    bail!(
                        "{} '{}' peers[{idx}] missing address+port or endpoint",
                        ep.endpoint_type,
                        ep.tag
                    );
                };
                let mut allowed_ips = Vec::new();
                if p.allowed_ips.0.is_empty() {
                    allowed_ips.push("0.0.0.0/0".parse().unwrap());
                    allowed_ips.push("::/0".parse().unwrap());
                } else {
                    for cidr in &p.allowed_ips.0 {
                        let (ip, pfx) = parse_ip_or_cidr(cidr)?;
                        allowed_ips.push(IpNet::new(ip, pfx)?);
                    }
                }
                peers.push(PeerConfig {
                    endpoint_target: TargetAddr::from_host_port(&host, port),
                    public_key,
                    preshared_key,
                    allowed_ips,
                    persistent_keepalive: p
                        .persistent_keepalive_interval
                        .unwrap_or(UintRangeField::single(0)),
                    reserved: p.reserved.map(|r| r.0),
                });
            }
        }

        // Pre-validate X25519 shared secrets at config check time
        for p in &peers {
            let _ = x25519_shared(&local_priv, &p.public_key)?;
        }

        Ok(Self {
            tag: ep.tag.clone(),
            kind,
            local_priv,
            local_pub,
            ip_cfg: VirtualIpConfig {
                local_v4,
                local_v6,
                mtu,
            },
            obf,
            peers: Arc::new(StdRwLock::new(peers)),
            dial_opts,
            net_epoch: Arc::new(AtomicU32::new(0)),
            swap_epoch: Arc::new(AtomicU32::new(0)),
            net_change: Arc::new(Notify::new()),
            runtime: Mutex::new(None),
        })
    }

    async fn get_or_start_runtime(&self) -> Result<Arc<WgRuntime>> {
        let mut guard = self.runtime.lock().await;
        if let Some(rt) = guard.as_ref() {
            return Ok(Arc::clone(rt));
        }

        // Never await DNS under `self.runtime` mutex (prevents self-deadlock on DNS self-detour
        // and avoids stalling concurrent dials). Bind separate IPv4 + best-effort IPv6 UDP sockets
        // because `bind_udp_with_opts(true, ...)` sets `IPV6_V6ONLY`.
        let initial_epoch = self.net_epoch.load(Ordering::Acquire);
        let (peers_snapshot, initial_swap_epoch) = {
            let guard = self.peers.read().unwrap_or_else(|e| e.into_inner());
            (guard.clone(), self.swap_epoch.load(Ordering::Acquire))
        };
        let mut peer_states = Vec::with_capacity(peers_snapshot.len());
        for pcfg in peers_snapshot {
            peer_states.push(PeerState::new(&self.local_priv, pcfg, &self.obf)?);
        }

        let udp = UdpPair::bind(&self.dial_opts)?;
        let (tx_to_tunnel, rx_from_stack) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_to_stack, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(1024);
        let l3_hub = L3Hub::new(self.ip_cfg.clone(), tx_to_tunnel.clone());
        let inbound_disp = L3Dispatcher::new(tx_to_stack, Arc::clone(&l3_hub));
        let stack = VirtualIpStack::spawn(self.ip_cfg.clone(), tx_to_tunnel, rx_from_tunnel)?;

        let start_instant = Instant::now();
        let initial_snap = build_snapshot(&udp, &peer_states, &self.obf);
        let (snap_tx, snap_rx_tx) = watch::channel(initial_snap);
        let snap_rx_rx = snap_rx_tx.clone();
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<CtrlEvent>(128);
        let (stage_tx, stage_rx) = mpsc::channel::<(usize, Vec<u8>)>(64);

        let tx_handle = {
            let obf = self.obf.clone();
            let mtu = self.ip_cfg.mtu;
            let ctrl_tx_c = ctrl_tx.clone();
            tokio::spawn(async move {
                run_tx_worker(
                    rx_from_stack,
                    snap_rx_tx,
                    stage_tx,
                    ctrl_tx_c,
                    obf,
                    mtu,
                    start_instant,
                )
                .await;
            })
        };

        let rx_handle = {
            let obf = self.obf.clone();
            let mtu = self.ip_cfg.mtu;
            let ctrl_tx_c = ctrl_tx.clone();
            tokio::spawn(async move {
                run_rx_worker(snap_rx_rx, ctrl_tx_c, inbound_disp, obf, mtu).await;
            })
        };

        let tag = self.tag.clone();
        let local_priv = self.local_priv;
        let local_pub = self.local_pub;
        let mtu = self.ip_cfg.mtu;
        let obf = self.obf.clone();
        let dial_opts = self.dial_opts.clone();
        let shared_peers = Arc::clone(&self.peers);
        let net_epoch = Arc::clone(&self.net_epoch);
        let swap_epoch = Arc::clone(&self.swap_epoch);
        let net_change = Arc::clone(&self.net_change);
        let ctrl_handle = tokio::spawn(async move {
            run_wg_control(
                tag,
                local_priv,
                local_pub,
                mtu,
                obf,
                dial_opts,
                udp,
                peer_states,
                shared_peers,
                snap_tx,
                stage_rx,
                ctrl_rx,
                net_epoch,
                swap_epoch,
                net_change,
                initial_epoch,
                initial_swap_epoch,
                start_instant,
            )
            .await;
        });

        let rt = Arc::new(WgRuntime {
            stack,
            l3_hub,
            _engine_guard: EngineAbortGuard([ctrl_handle, tx_handle, rx_handle]),
        });
        *guard = Some(Arc::clone(&rt));
        Ok(rt)
    }
}

impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn supports_l3(&self) -> bool {
        true
    }

    fn l3_families(&self) -> (bool, bool) {
        (
            self.ip_cfg.local_v4.is_some(),
            self.ip_cfg.local_v6.is_some(),
        )
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.l3_hub.attach()
        })
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_tcp(target, &self.dial_opts).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_udp(self.dial_opts.clone()).await
        })
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.net_change.notify_waiters();
    }

    fn supports_endpoint_swap(&self) -> bool {
        true
    }

    fn swap_endpoint(&self, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ep_raw = spec.endpoint.trim();
        if ep_raw.is_empty() {
            bail!("{} '{}': swap endpoint is required", self.kind, self.tag);
        }
        let (host, port) = split_host_port_default(ep_raw, 0)?;
        if host.is_empty()
            || host.len() > 255
            || host.bytes().any(|b| {
                b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'[' || b == b']'
            })
        {
            bail!("{} '{}': invalid swap endpoint host", self.kind, self.tag);
        }
        if port == 0 {
            bail!(
                "{} '{}': swap endpoint '{ep_raw}' requires port 1..65535",
                self.kind,
                self.tag
            );
        }
        let new_target = TargetAddr::from_host_port(&host, port);

        let new_pub = match spec
            .peer_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => {
                let pk = decode_wg_key(s).with_context(|| {
                    format!("{} '{}': invalid swap peer_public_key", self.kind, self.tag)
                })?;
                // Pre-validate non-degenerate DH before mutating live peer state.
                let _ = x25519_shared(&self.local_priv, &pk)?;
                Some(pk)
            }
            None => None,
        };
        let new_psk = match spec.preshared_key.as_ref().map(|s| s.as_str()) {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    Some([0u8; 32])
                } else {
                    Some(decode_wg_key(t).with_context(|| {
                        format!("{} '{}': invalid swap preshared_key", self.kind, self.tag)
                    })?)
                }
            }
            None => None,
        };

        {
            let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
            let Some(primary) = peers.first_mut() else {
                bail!("{} '{}': no configured peers to swap", self.kind, self.tag);
            };
            primary.endpoint_target = new_target.clone();
            if let Some(pk) = new_pub {
                primary.public_key = pk;
            }
            if let Some(psk) = new_psk {
                primary.preshared_key = psk;
            }
            if let Some(res) = spec.reserved {
                primary.reserved = Some(res);
            }
            self.swap_epoch.fetch_add(1, Ordering::AcqRel);
        }

        self.net_change.notify_waiters();
        log::info!(
            "{} '{}': live endpoint swapped to {new_target}",
            self.kind,
            self.tag
        );
        Ok(EndpointSwapResult {
            tag: self.tag.clone(),
            kind: self.kind.to_string(),
            endpoint: new_target.to_string(),
            sni: None,
            transport: None,
        })
    }
}

fn tune_wg_udp_socket(sock: &UdpSocket) {
    let sr = SockRef::from(sock);
    let _ = sr.set_recv_buffer_size(WG_UDP_SOCKBUF_BYTES);
    let _ = sr.set_send_buffer_size(WG_UDP_SOCKBUF_BYTES);
}

#[derive(Clone)]
struct UdpPair {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

impl UdpPair {
    fn bind(opts: &DialOptions) -> Result<Self> {
        let v4 = bind_udp_with_opts(false, opts).ok().map(|s| {
            tune_wg_udp_socket(&s);
            Arc::new(s)
        });
        let v6 = bind_udp_with_opts(true, opts).ok().map(|s| {
            tune_wg_udp_socket(&s);
            Arc::new(s)
        });
        if v4.is_none() && v6.is_none() {
            bail!("failed to bind either IPv4 or IPv6 UDP socket for WireGuard/AWG");
        }
        Ok(Self { v4, v6 })
    }

    fn supports_addr(&self, addr: SocketAddr) -> bool {
        if addr.is_ipv6() {
            self.v6.is_some()
        } else {
            self.v4.is_some()
        }
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        let sock = if addr.is_ipv6() {
            self.v6.as_ref()
        } else {
            self.v4.as_ref()
        };
        match sock {
            Some(s) => s.send_to(data, addr).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "matching IPv4/IPv6 UDP socket unavailable",
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn socket_addr_to_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            unsafe {
                std::ptr::write_unaligned(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                    sa,
                );
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_flowinfo = v6.flowinfo().to_be();
            sa.sin6_addr.s6_addr = v6.ip().octets();
            sa.sin6_scope_id = v6.scope_id();
            unsafe {
                std::ptr::write_unaligned(
                    (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                    sa,
                );
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

#[cfg(target_os = "linux")]
fn storage_to_socket_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    let len = len as usize;
    if len < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    match storage.ss_family as libc::c_int {
        libc::AF_INET if len >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sa.sin_port);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if len >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sa = unsafe {
                std::ptr::read_unaligned(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                u32::from_be(sa.sin6_flowinfo),
                sa.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn sendmmsg_raw(
    fd: libc::c_int,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch_addrs: &mut [libc::sockaddr_storage],
) -> std::io::Result<usize> {
    let count = bufs
        .len()
        .min(addrs.len())
        .min(scratch_addrs.len())
        .min(WG_BATCH_SIZE);
    if count == 0 {
        return Ok(0);
    }
    let mut iovs: [libc::iovec; WG_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut hdrs: [libc::mmsghdr; WG_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut slens = [0 as libc::socklen_t; WG_BATCH_SIZE];
    for i in 0..count {
        let (st, slen) = socket_addr_to_storage(addrs[i]);
        scratch_addrs[i] = st;
        slens[i] = slen;
        iovs[i].iov_base = bufs[i].as_ptr() as *mut libc::c_void;
        iovs[i].iov_len = bufs[i].len();
    }
    // Derive base raw pointers once after all slice writes complete so prior pointers
    // are never invalidated by subsequent `&mut slice[i]` reborrows (Stacked Borrows).
    let addrs_ptr = scratch_addrs.as_mut_ptr();
    let iovs_ptr = iovs.as_mut_ptr();
    for (i, hdr) in hdrs.iter_mut().enumerate().take(count) {
        hdr.msg_hdr.msg_name = unsafe { addrs_ptr.add(i) }.cast();
        hdr.msg_hdr.msg_namelen = slens[i];
        hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
        hdr.msg_hdr.msg_iovlen = 1 as _;
        hdr.msg_hdr.msg_control = std::ptr::null_mut();
        hdr.msg_hdr.msg_controllen = 0 as _;
        hdr.msg_hdr.msg_flags = 0;
        hdr.msg_len = 0;
    }
    loop {
        let n = unsafe {
            libc::sendmmsg(
                fd,
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn send_batch_on_socket(
    sock: &UdpSocket,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch_addrs: &mut [libc::sockaddr_storage; WG_BATCH_SIZE],
) {
    let total = bufs.len().min(addrs.len()).min(WG_BATCH_SIZE);
    let mut offset = 0;
    while offset < total {
        let remaining = total - offset;
        match sock.try_io(Interest::WRITABLE, || {
            sendmmsg_raw(
                sock.as_raw_fd(),
                &bufs[offset..offset + remaining],
                &addrs[offset..offset + remaining],
                &mut scratch_addrs[..remaining],
            )
        }) {
            Ok(0) => break,
            Ok(sent) => offset += sent,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if sock.writable().await.is_err() {
                    break;
                }
            }
            Err(_) => {
                offset += 1;
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn send_udp_batch(
    udp: &UdpPair,
    bufs: &[Vec<u8>],
    addrs: &[SocketAddr],
    scratch_addrs: &mut [libc::sockaddr_storage; WG_BATCH_SIZE],
) {
    let total = bufs.len().min(addrs.len());
    let mut i = 0;
    while i < total {
        let is_v6 = addrs[i].is_ipv6();
        let mut end = i + 1;
        while end < total && end - i < WG_BATCH_SIZE && addrs[end].is_ipv6() == is_v6 {
            end += 1;
        }
        let sock = if is_v6 {
            udp.v6.as_deref()
        } else {
            udp.v4.as_deref()
        };
        if let Some(s) = sock {
            send_batch_on_socket(s, &bufs[i..end], &addrs[i..end], scratch_addrs).await;
        }
        i = end;
    }
}

#[cfg(not(target_os = "linux"))]
async fn send_udp_batch(udp: &UdpPair, bufs: &[Vec<u8>], addrs: &[SocketAddr]) {
    for (buf, &addr) in bufs.iter().zip(addrs.iter()) {
        let _ = udp.send_to(buf, addr).await;
    }
}

#[cfg(target_os = "linux")]
fn alloc_zeroed_sockaddr_batch() -> Box<[libc::sockaddr_storage; WG_BATCH_SIZE]> {
    // Allocate directly on the heap via Vec to avoid materializing an 8 KiB temporary
    // `[sockaddr_storage; 64]` on 128 KiB MIPS32 stacks.
    let mut v: Vec<libc::sockaddr_storage> = Vec::with_capacity(WG_BATCH_SIZE);
    for _ in 0..WG_BATCH_SIZE {
        v.push(unsafe { std::mem::zeroed() });
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[cfg(target_os = "linux")]
struct RxBatchBuffers {
    pkts: Vec<Vec<u8>>,
    lens: [usize; WG_BATCH_SIZE],
    src_addrs: [Option<SocketAddr>; WG_BATCH_SIZE],
    raw_addrs: Box<[libc::sockaddr_storage; WG_BATCH_SIZE]>,
}

#[cfg(target_os = "linux")]
impl RxBatchBuffers {
    fn new(pkt_cap: usize) -> Self {
        let mut pkts = Vec::with_capacity(WG_BATCH_SIZE);
        for _ in 0..WG_BATCH_SIZE {
            pkts.push(vec![0u8; pkt_cap]);
        }
        let raw_addrs = alloc_zeroed_sockaddr_batch();
        Self {
            pkts,
            lens: [0; WG_BATCH_SIZE],
            src_addrs: [None; WG_BATCH_SIZE],
            raw_addrs,
        }
    }
}

#[cfg(target_os = "linux")]
fn recvmmsg_raw(fd: libc::c_int, rx: &mut RxBatchBuffers) -> std::io::Result<usize> {
    let count = rx.pkts.len().min(WG_BATCH_SIZE);
    let mut iovs: [libc::iovec; WG_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut hdrs: [libc::mmsghdr; WG_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let storage_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    for (iov, pkt) in iovs[..count].iter_mut().zip(rx.pkts[..count].iter_mut()) {
        iov.iov_base = pkt.as_mut_ptr().cast();
        iov.iov_len = pkt.len();
    }
    // Derive base raw pointers once so `hdrs[0..count]` share one provenance without
    // per-iteration `&mut` reborrows invalidating earlier pointers.
    let addrs_ptr = rx.raw_addrs.as_mut_ptr();
    let iovs_ptr = iovs.as_mut_ptr();
    for (i, hdr) in hdrs.iter_mut().enumerate().take(count) {
        hdr.msg_hdr.msg_name = unsafe { addrs_ptr.add(i) }.cast();
        hdr.msg_hdr.msg_namelen = storage_len;
        hdr.msg_hdr.msg_iov = unsafe { iovs_ptr.add(i) };
        hdr.msg_hdr.msg_iovlen = 1 as _;
        hdr.msg_hdr.msg_control = std::ptr::null_mut();
        hdr.msg_hdr.msg_controllen = 0 as _;
        hdr.msg_hdr.msg_flags = 0;
        hdr.msg_len = 0;
    }
    loop {
        let n = unsafe {
            libc::recvmmsg(
                fd,
                hdrs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n >= 0 {
            let got = (n as usize).min(count);
            for (i, hdr) in hdrs.iter().enumerate().take(got) {
                if (hdr.msg_hdr.msg_flags & libc::MSG_TRUNC) != 0 {
                    rx.lens[i] = 0;
                    rx.src_addrs[i] = None;
                } else {
                    rx.lens[i] = (hdr.msg_len as usize).min(rx.pkts[i].len());
                    rx.src_addrs[i] =
                        storage_to_socket_addr(&rx.raw_addrs[i], hdr.msg_hdr.msg_namelen);
                }
            }
            return Ok(got);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn wait_readable_opt(sock: Option<&UdpSocket>) -> std::io::Result<()> {
    match sock {
        Some(s) => s.readable().await,
        None => std::future::pending().await,
    }
}

#[cfg(not(target_os = "linux"))]
async fn recv_udp_opt(
    sock: Option<&UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

struct PeerFastEntry {
    allowed_ips: Vec<IpNet>,
    reserved: Option<[u8; 3]>,
    active_addr: Option<SocketAddr>,
    roam_notified: AtomicBool,
    current: Option<Arc<SessionKeypair>>,
    previous: Option<Arc<SessionKeypair>>,
    activity: Arc<PeerActivity>,
}

impl PeerFastEntry {
    fn matches_allowed_ip(&self, ip: IpAddr) -> Option<u8> {
        let mut best: Option<u8> = None;
        for net in &self.allowed_ips {
            if net.contains(&ip) {
                let pfx = net.prefix_len();
                if best.is_none_or(|b| pfx > b) {
                    best = Some(pfx);
                }
            }
        }
        best
    }
}

struct DataPlaneSnapshot {
    udp: UdpPair,
    has_reserved: bool,
    any_pending_hs: bool,
    peers: Vec<PeerFastEntry>,
}

fn build_snapshot(
    udp: &UdpPair,
    peers: &[PeerState],
    obf: &AwgObfConfig,
) -> Arc<DataPlaneSnapshot> {
    let has_reserved = obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());
    let any_pending_hs = peers.iter().any(|p| p.pending_hs.is_some());
    let fast_peers = peers
        .iter()
        .map(|p| PeerFastEntry {
            allowed_ips: p.cfg.allowed_ips.clone(),
            reserved: p.cfg.reserved,
            active_addr: p.current_addr(udp),
            roam_notified: AtomicBool::new(false),
            current: p.current.as_ref().map(Arc::clone),
            previous: p.previous.as_ref().map(Arc::clone),
            activity: Arc::clone(&p.activity),
        })
        .collect();
    Arc::new(DataPlaneSnapshot {
        udp: udp.clone(),
        has_reserved,
        any_pending_hs,
        peers: fast_peers,
    })
}

fn publish_snapshot(
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    udp: &UdpPair,
    peers: &[PeerState],
    obf: &AwgObfConfig,
) {
    let _ = snap_tx.send(build_snapshot(udp, peers, obf));
}

enum CtrlEvent {
    HandshakePacket {
        raw: Vec<u8>,
        src_addr: SocketAddr,
    },
    NeedRekey(usize),
    PeerRoamed {
        peer_idx: usize,
        src_addr: SocketAddr,
    },
}

fn lookup_peer_by_ip_fast(peers: &[PeerFastEntry], ip: IpAddr) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (idx, p) in peers.iter().enumerate() {
        if let Some(pfx) = p.matches_allowed_ip(ip)
            && best.is_none_or(|(_, best_pfx)| pfx > best_pfx)
        {
            best = Some((idx, pfx));
        }
    }
    best.map(|(idx, _)| idx)
}

fn route_ip_to_peer_fast(peers: &[PeerFastEntry], pkt: &[u8]) -> Option<usize> {
    if pkt.is_empty() {
        return None;
    }
    let dst_ip = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[24..40]);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    lookup_peer_by_ip_fast(peers, dst_ip)
}

fn route_src_ip_to_peer_fast(peers: &[PeerFastEntry], pkt: &[u8]) -> Option<usize> {
    if pkt.is_empty() {
        return None;
    }
    let src_ip = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
        6 if pkt.len() >= 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[8..24]);
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    lookup_peer_by_ip_fast(peers, src_ip)
}

/// Shared lazy-initialized thread pool for parallel WireGuard/AWG 3.x AEAD crypto
/// (userspace analogue of Linux kernel WireGuard `padata`).
///
/// Spawns at most `available_parallelism().clamp(1, 4) - 1` lightweight helper threads
/// (128 KiB stack each, MIPS32-safe) across the entire process. On single-core devices
/// or small bursts (`< WG_PARALLEL_MIN_BATCH`) work executes inline with zero synchronization.
type CryptoJobFn = Box<dyn FnOnce() + Send + 'static>;
type CryptoJobQueue = Arc<(StdMutex<VecDeque<CryptoJobFn>>, Condvar)>;

struct WgCryptoPool {
    queue: CryptoJobQueue,
    total_workers: usize,
}

static WG_CRYPTO_POOL: OnceLock<WgCryptoPool> = OnceLock::new();

thread_local! {
    static WG_TLS_RNG: RefCell<FastCsprng> = RefCell::new(FastCsprng::new());
}

struct DoneGuard(Arc<(StdMutex<usize>, Condvar)>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let mut rem = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        if *rem > 0 {
            *rem -= 1;
            if *rem == 0 {
                self.0.1.notify_one();
            }
        }
    }
}

impl WgCryptoPool {
    fn global() -> &'static Self {
        WG_CRYPTO_POOL.get_or_init(|| {
            let total_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 4);
            let queue: CryptoJobQueue = Arc::new((StdMutex::new(VecDeque::new()), Condvar::new()));
            let mut spawned = 0usize;
            for idx in 1..total_workers {
                let q = Arc::clone(&queue);
                let res = std::thread::Builder::new()
                    .name(format!("awgm-wg-crypto-{idx}"))
                    .stack_size(WG_CRYPTO_WORKER_STACK)
                    .spawn(move || {
                        loop {
                            let task = {
                                let (lock, cv) = &*q;
                                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                                while guard.is_empty() {
                                    guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                                }
                                guard.pop_front()
                            };
                            if let Some(job) = task {
                                job();
                            }
                        }
                    });
                if res.is_ok() {
                    spawned += 1;
                }
            }
            Self {
                queue,
                total_workers: 1 + spawned,
            }
        })
    }

    fn execute_chunks<T, R, F>(&self, mut chunks: Vec<Vec<T>>, f: F) -> Vec<Vec<R>>
    where
        T: Send + 'static,
        R: Send + 'static,
        F: Fn(Vec<T>) -> Vec<R> + Send + Sync + 'static,
    {
        if chunks.len() <= 1 || self.total_workers <= 1 {
            return chunks.into_iter().map(f).collect();
        }
        let num_chunks = chunks.len();
        let first_chunk = chunks.remove(0);
        let helper_chunks = chunks.len();
        let f = Arc::new(f);
        let results: Arc<StdMutex<Vec<Option<Vec<R>>>>> =
            Arc::new(StdMutex::new((0..num_chunks).map(|_| None).collect()));
        let done: Arc<(StdMutex<usize>, Condvar)> =
            Arc::new((StdMutex::new(helper_chunks), Condvar::new()));

        {
            let (lock, cv) = &*self.queue;
            let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
            for (offset, chunk) in chunks.into_iter().enumerate() {
                let slot = offset + 1;
                let f_c = Arc::clone(&f);
                let res_c = Arc::clone(&results);
                let done_c = Arc::clone(&done);
                q.push_back(Box::new(move || {
                    let _guard = DoneGuard(done_c);
                    let out = f_c(chunk);
                    let mut r = res_c.lock().unwrap_or_else(|e| e.into_inner());
                    r[slot] = Some(out);
                }));
            }
            cv.notify_all();
        }

        let first_out = f(first_chunk);
        {
            let (lock, cv) = &*done;
            let mut rem = lock.lock().unwrap_or_else(|e| e.into_inner());
            while *rem > 0 {
                rem = cv.wait(rem).unwrap_or_else(|e| e.into_inner());
            }
        }

        let mut all = Vec::with_capacity(num_chunks);
        all.push(first_out);
        let mut r = results.lock().unwrap_or_else(|e| e.into_inner());
        for slot in r.iter_mut().skip(1) {
            if let Some(chunk_out) = slot.take() {
                all.push(chunk_out);
            }
        }
        all
    }
}

struct TxCryptoJob {
    kp: Arc<SessionKeypair>,
    plaintext: Vec<u8>,
    wire: Vec<u8>,
    nonce_val: u64,
    msg_type: u32,
    pad_len: usize,
    addr: SocketAddr,
}

struct TxCryptoDone {
    wire: Vec<u8>,
    addr: SocketAddr,
    ok: bool,
}

fn crypto_encrypt_tx_chunk(jobs: Vec<TxCryptoJob>, obf: &AwgObfConfig) -> Vec<TxCryptoDone> {
    WG_TLS_RNG.with(|cell| {
        let mut rng = cell.borrow_mut();
        let mut out = Vec::with_capacity(jobs.len());
        for mut job in jobs {
            let padded_plain_len = job.plaintext.len() + job.pad_len;
            let total_len = obf.s4 + MSG_TRANSPORT_HEADER_SIZE + padded_plain_len + AEAD_TAG_SIZE;
            job.wire.clear();
            job.wire.resize(total_len, 0);
            if obf.s4 > 0 {
                rng.fill_bytes(&mut job.wire[..obf.s4]);
            }
            let hdr_start = obf.s4;
            let hdr_end = hdr_start + MSG_TRANSPORT_HEADER_SIZE;
            job.wire[hdr_start..hdr_start + 4].copy_from_slice(&job.msg_type.to_le_bytes());
            job.wire[hdr_start + 4..hdr_start + 8]
                .copy_from_slice(&job.kp.remote_index.to_le_bytes());
            job.wire[hdr_start + 8..hdr_start + 16].copy_from_slice(&job.nonce_val.to_le_bytes());

            let content_start = hdr_end;
            let content_end = content_start + padded_plain_len;
            job.wire[content_start..content_start + job.plaintext.len()]
                .copy_from_slice(&job.plaintext);

            let mut aead_nonce = [0u8; 12];
            aead_nonce[4..12].copy_from_slice(&job.nonce_val.to_le_bytes());
            let ok = match job.kp.send_cipher.seal_in_place_detached(
                &aead_nonce,
                &[],
                &mut job.wire[content_start..content_end],
            ) {
                Ok(tag) => {
                    job.wire[content_end..content_end + AEAD_TAG_SIZE].copy_from_slice(&tag);
                    if let Some(mut cip) = obf.init_header_cipher(&job.wire) {
                        cip.apply_keystream(&mut job.wire[hdr_start..hdr_end]);
                    }
                    true
                }
                Err(_) => false,
            };
            out.push(TxCryptoDone {
                wire: job.wire,
                addr: job.addr,
                ok,
            });
        }
        out
    })
}

#[cfg(any(target_os = "linux", test))]
struct RxCryptoJob {
    slot: usize,
    buf: Vec<u8>,
    len: usize,
    src_addr: SocketAddr,
}

#[cfg(any(target_os = "linux", test))]
struct DecryptedRxMeta {
    peer_idx: usize,
    is_current: bool,
    counter: u64,
    plain_start: usize,
    plain_end: usize,
}

#[cfg(any(target_os = "linux", test))]
struct RxCryptoDone {
    slot: usize,
    buf: Vec<u8>,
    src_addr: SocketAddr,
    handshake_copy: Option<Vec<u8>>,
    decrypted: Option<DecryptedRxMeta>,
}

#[cfg(any(target_os = "linux", test))]
fn crypto_decrypt_rx_chunk(
    jobs: Vec<RxCryptoJob>,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
) -> Vec<RxCryptoDone> {
    let has_hpk = obf.header_protection_key.is_some();
    let padding = obf.s4;
    let mut out = Vec::with_capacity(jobs.len());

    for mut job in jobs {
        let mut handshake_copy = None;
        let mut decrypted = None;
        let raw = &mut job.buf[..job.len];

        if raw.len() >= MSG_TRANSPORT_MIN_SIZE {
            let mut hdr_mask = [0u8; MSG_TRANSPORT_HEADER_SIZE];
            if has_hpk && let Some(mut c) = obf.init_header_cipher(raw) {
                c.apply_keystream(&mut hdr_mask);
            }
            let type_hash = [hdr_mask[0], hdr_mask[1], hdr_mask[2], hdr_mask[3]];

            if snap.any_pending_hs {
                let maybe_resp =
                    obf.probe_type(raw, WgMsgKind::Response, type_hash, snap.has_reserved);
                let maybe_cookie = !obf.disable_cookies
                    && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, snap.has_reserved);
                if maybe_resp || maybe_cookie {
                    handshake_copy = Some(raw.to_vec());
                }
            }

            if obf.probe_type(raw, WgMsgKind::Transport, type_hash, snap.has_reserved) {
                if has_hpk {
                    let hdr = &mut raw[padding..padding + MSG_TRANSPORT_HEADER_SIZE];
                    for i in 0..MSG_TRANSPORT_HEADER_SIZE {
                        hdr[i] ^= hdr_mask[i];
                    }
                }
                let msg = &mut raw[padding..];
                if msg.len() >= MSG_TRANSPORT_MIN_SIZE {
                    let receiver_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
                    let counter = u64::from_le_bytes([
                        msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
                    ]);
                    let content_end = msg.len() - AEAD_TAG_SIZE;
                    let mut tag = [0u8; AEAD_TAG_SIZE];
                    tag.copy_from_slice(&msg[content_end..]);
                    let mut aead_nonce = [0u8; 12];
                    aead_nonce[4..12].copy_from_slice(&counter.to_le_bytes());

                    for (peer_idx, peer) in snap.peers.iter().enumerate() {
                        let Some((kp, is_current)) = (if let Some(cur) = peer.current.as_ref()
                            && cur.local_index == receiver_index
                        {
                            Some((cur, true))
                        } else if let Some(prev) = peer.previous.as_ref()
                            && prev.local_index == receiver_index
                        {
                            Some((prev, false))
                        } else {
                            None
                        }) else {
                            continue;
                        };
                        if kp.created.elapsed() >= kp.reject_after {
                            continue;
                        }
                        if kp
                            .recv_cipher
                            .open_in_place_detached(
                                &aead_nonce,
                                &[],
                                &mut msg[MSG_TRANSPORT_HEADER_SIZE..content_end],
                                &tag,
                            )
                            .is_ok()
                        {
                            decrypted = Some(DecryptedRxMeta {
                                peer_idx,
                                is_current,
                                counter,
                                plain_start: padding + MSG_TRANSPORT_HEADER_SIZE,
                                plain_end: padding + content_end,
                            });
                            break;
                        }
                    }
                }
            }
        }

        out.push(RxCryptoDone {
            slot: job.slot,
            buf: job.buf,
            src_addr: job.src_addr,
            handshake_copy,
            decrypted,
        });
    }
    out
}

/// Completes replay-window validation, AllowedIPs/RPF enforcement, rekey signaling,
/// and L3 dispatch strictly in original packet order after parallel AEAD decryption.
#[cfg(any(target_os = "linux", test))]
fn finalize_decrypted_rx(
    meta: DecryptedRxMeta,
    buf: &[u8],
    src_addr: SocketAddr,
    snap: &DataPlaneSnapshot,
    padding: usize,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
) {
    let Some(peer) = snap.peers.get(meta.peer_idx) else {
        return;
    };
    let kp = if meta.is_current {
        peer.current.as_ref()
    } else {
        peer.previous.as_ref()
    };
    let Some(kp) = kp else {
        return;
    };
    {
        let mut replay = kp.replay.lock().unwrap_or_else(|e| e.into_inner());
        if !replay.validate_and_record(meta.counter) {
            return;
        }
    }

    let plain = &buf[meta.plain_start..meta.plain_end];
    let obs_window = padding + MSG_TRANSPORT_MIN_SIZE + plain.len();
    peer.activity.observe_udp_window(obs_window);

    let need_rekey = if meta.is_current && kp.should_rekey() {
        kp.rekey_needed.store(true, Ordering::Relaxed);
        !kp.rekey_notified.swap(true, Ordering::Relaxed)
    } else {
        false
    };

    if peer.active_addr != Some(src_addr)
        && !peer.roam_notified.swap(true, Ordering::Relaxed)
        && ctrl_tx
            .try_send(CtrlEvent::PeerRoamed {
                peer_idx: meta.peer_idx,
                src_addr,
            })
            .is_err()
    {
        peer.roam_notified.store(false, Ordering::Relaxed);
    }

    if !plain.is_empty() && plain[0] != 0 {
        let extracted = match plain[0] >> 4 {
            4 => {
                if plain.len() >= 20 {
                    let total_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
                    if total_len >= 20 && total_len <= plain.len() {
                        let src =
                            IpAddr::V4(Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]));
                        Some((&plain[..total_len], src))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            6 => {
                if plain.len() >= 40 {
                    let payload_len = u16::from_be_bytes([plain[4], plain[5]]) as usize;
                    let total_len = 40 + payload_len;
                    if total_len <= plain.len() {
                        let mut src_b = [0u8; 16];
                        src_b.copy_from_slice(&plain[8..24]);
                        Some((&plain[..total_len], IpAddr::V6(Ipv6Addr::from(src_b))))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some((trimmed, src_ip)) = extracted
            && peer.matches_allowed_ip(src_ip).is_some()
        {
            peer.activity.note_recv(true);
            let ip_pkt = trimmed.to_vec();
            if route_src_ip_to_peer_fast(&snap.peers, &ip_pkt) == Some(meta.peer_idx) {
                inbound_disp.dispatch(ip_pkt);
            }
        } else {
            peer.activity.note_recv(false);
        }
    } else {
        peer.activity.note_recv(false);
    }

    if need_rekey
        && ctrl_tx
            .try_send(CtrlEvent::NeedRekey(meta.peer_idx))
            .is_err()
        && let Some(cur) = peer.current.as_ref()
    {
        cur.rekey_notified.store(false, Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
fn process_rx_batch(
    rx_bufs: &mut RxBatchBuffers,
    n: usize,
    snap: &Arc<DataPlaneSnapshot>,
    obf: &Arc<AwgObfConfig>,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
) {
    let pool = WgCryptoPool::global();
    if n < WG_PARALLEL_MIN_BATCH || pool.total_workers <= 1 {
        for i in 0..n {
            let len = rx_bufs.lens[i];
            if let Some(src_addr) = rx_bufs.src_addrs[i]
                && len >= MSG_TRANSPORT_MIN_SIZE
            {
                handle_rx_datagram(
                    &mut rx_bufs.pkts[i][..len],
                    src_addr,
                    snap,
                    obf,
                    inbound_disp,
                    ctrl_tx,
                );
            }
        }
        return;
    }

    let mut valid_count = 0usize;
    for i in 0..n {
        if rx_bufs.src_addrs[i].is_some() && rx_bufs.lens[i] >= MSG_TRANSPORT_MIN_SIZE {
            valid_count += 1;
        }
    }
    if valid_count < WG_PARALLEL_MIN_BATCH {
        for i in 0..n {
            let len = rx_bufs.lens[i];
            if let Some(src_addr) = rx_bufs.src_addrs[i]
                && len >= MSG_TRANSPORT_MIN_SIZE
            {
                handle_rx_datagram(
                    &mut rx_bufs.pkts[i][..len],
                    src_addr,
                    snap,
                    obf,
                    inbound_disp,
                    ctrl_tx,
                );
            }
        }
        return;
    }

    let num_chunks = pool.total_workers.min(valid_count / 2).max(1);
    let chunk_cap = valid_count.div_ceil(num_chunks);
    let mut chunks: Vec<Vec<RxCryptoJob>> = (0..num_chunks)
        .map(|_| Vec::with_capacity(chunk_cap))
        .collect();
    let pkt_cap = rx_bufs
        .pkts
        .first()
        .map(|b| b.len())
        .unwrap_or(2560)
        .max(2560);
    let mut seq = 0usize;
    for i in 0..n {
        let len = rx_bufs.lens[i];
        if let Some(src_addr) = rx_bufs.src_addrs[i]
            && len >= MSG_TRANSPORT_MIN_SIZE
        {
            let buf = std::mem::take(&mut rx_bufs.pkts[i]);
            let cidx = (seq / chunk_cap).min(num_chunks - 1);
            chunks[cidx].push(RxCryptoJob {
                slot: i,
                buf,
                len,
                src_addr,
            });
            seq += 1;
        }
    }
    chunks.retain(|c| !c.is_empty());

    let snap_c = Arc::clone(snap);
    let obf_c = Arc::clone(obf);
    let done_chunks = pool.execute_chunks(chunks, move |chunk| {
        crypto_decrypt_rx_chunk(chunk, &snap_c, &obf_c)
    });

    let padding = obf.s4;
    for chunk in done_chunks {
        for item in chunk {
            if let Some(hs) = item.handshake_copy {
                let _ = ctrl_tx.try_send(CtrlEvent::HandshakePacket {
                    raw: hs,
                    src_addr: item.src_addr,
                });
            }
            if let Some(meta) = item.decrypted {
                finalize_decrypted_rx(
                    meta,
                    &item.buf,
                    item.src_addr,
                    snap,
                    padding,
                    inbound_disp,
                    ctrl_tx,
                );
            }
            rx_bufs.pkts[item.slot] = item.buf;
        }
    }
    for pkt in rx_bufs.pkts.iter_mut().take(n) {
        if pkt.is_empty() {
            *pkt = vec![0u8; pkt_cap];
        }
    }
}

/// Dedicated TX worker task: drains IP packets from `rx_from_stack` in batches of up to 64,
/// encrypts in-place (parallelized across `WgCryptoPool` on multi-core hosts) into reusable slab
/// buffers using lock-free `FastCsprng` + `AtomicU64` nonces, and transmits via Linux `sendmmsg`.
/// Runs concurrently with `run_rx_worker`.
async fn run_tx_worker(
    mut rx_from_stack: mpsc::Receiver<Vec<u8>>,
    mut snap_rx: watch::Receiver<Arc<DataPlaneSnapshot>>,
    stage_tx: mpsc::Sender<(usize, Vec<u8>)>,
    ctrl_tx: mpsc::Sender<CtrlEvent>,
    obf: AwgObfConfig,
    mtu: usize,
    start_instant: Instant,
) {
    let obf = Arc::new(obf);
    let mut snap = snap_rx.borrow_and_update().clone();
    let mut rng = FastCsprng::new();
    let mut ip_batch: Vec<Vec<u8>> = Vec::with_capacity(WG_BATCH_SIZE);
    let slab_cap = (mtu + obf.s4 + 256).max(2048);
    let mut wire_bufs: Vec<Vec<u8>> = (0..WG_BATCH_SIZE)
        .map(|_| Vec::with_capacity(slab_cap))
        .collect();
    let mut wire_addrs: Vec<SocketAddr> = Vec::with_capacity(WG_BATCH_SIZE);
    #[cfg(target_os = "linux")]
    let mut scratch_addrs = alloc_zeroed_sockaddr_batch();
    let pool = WgCryptoPool::global();

    while let Some(first_pkt) = rx_from_stack.recv().await {
        ip_batch.clear();
        ip_batch.push(first_pkt);
        while ip_batch.len() < WG_BATCH_SIZE {
            match rx_from_stack.try_recv() {
                Ok(p) => ip_batch.push(p),
                Err(_) => break,
            }
        }

        if snap_rx.has_changed().unwrap_or(false) {
            snap = snap_rx.borrow_and_update().clone();
        }

        let now_sec = elapsed_sec_nonzero(start_instant);
        wire_addrs.clear();
        let mut wire_count = 0usize;

        if ip_batch.len() >= WG_PARALLEL_MIN_BATCH && pool.total_workers > 1 {
            let mut jobs: Vec<TxCryptoJob> = Vec::with_capacity(ip_batch.len());
            for pkt in ip_batch.drain(..) {
                let Some(peer_idx) = route_ip_to_peer_fast(&snap.peers, &pkt) else {
                    continue;
                };
                let peer = &snap.peers[peer_idx];
                if let Some(kp) = peer.current.as_ref()
                    && !kp.is_expired()
                    && let Some(addr) = peer.active_addr
                    && snap.udp.supports_addr(addr)
                {
                    let Some(nonce_val) = kp.next_send_nonce() else {
                        let _ = stage_tx.try_send((peer_idx, pkt));
                        continue;
                    };
                    let obs_window = obf.s4 + MSG_TRANSPORT_MIN_SIZE + pkt.len();
                    let udp_window = peer.activity.observe_udp_window(obs_window);
                    let pad_len =
                        obf.transport_padding_len_with_rng(pkt.len(), mtu, udp_window, &mut rng);
                    let msg_type = obf.pick_msg_type_with_rng(
                        MSG_TRANSPORT_TYPE,
                        obf.h4,
                        peer.reserved,
                        &mut rng,
                    );
                    peer.activity.note_sent(now_sec);
                    if kp.should_rekey() {
                        kp.rekey_needed.store(true, Ordering::Relaxed);
                        if !kp.rekey_notified.swap(true, Ordering::Relaxed)
                            && ctrl_tx.try_send(CtrlEvent::NeedRekey(peer_idx)).is_err()
                        {
                            kp.rekey_notified.store(false, Ordering::Relaxed);
                        }
                    }
                    let slot = jobs.len();
                    let wire = std::mem::take(&mut wire_bufs[slot]);
                    jobs.push(TxCryptoJob {
                        kp: Arc::clone(kp),
                        plaintext: pkt,
                        wire,
                        nonce_val,
                        msg_type,
                        pad_len,
                        addr,
                    });
                } else {
                    let _ = stage_tx.try_send((peer_idx, pkt));
                }
            }

            if !jobs.is_empty() {
                let num_chunks = pool.total_workers.min((jobs.len() / 2).max(1)).max(1);
                let chunk_cap = jobs.len().div_ceil(num_chunks);
                let mut chunks: Vec<Vec<TxCryptoJob>> = (0..num_chunks)
                    .map(|_| Vec::with_capacity(chunk_cap))
                    .collect();
                for (idx, job) in jobs.into_iter().enumerate() {
                    let cidx = (idx / chunk_cap).min(num_chunks - 1);
                    chunks[cidx].push(job);
                }
                chunks.retain(|c| !c.is_empty());
                let obf_c = Arc::clone(&obf);
                let done_chunks = pool
                    .execute_chunks(chunks, move |chunk| crypto_encrypt_tx_chunk(chunk, &obf_c));
                let mut failed_bufs: Vec<Vec<u8>> = Vec::new();
                for chunk in done_chunks {
                    for item in chunk {
                        if item.ok {
                            wire_bufs[wire_count] = item.wire;
                            wire_addrs.push(item.addr);
                            wire_count += 1;
                        } else {
                            failed_bufs.push(item.wire);
                        }
                    }
                }
                for (offset, buf) in failed_bufs.into_iter().enumerate() {
                    wire_bufs[wire_count + offset] = buf;
                }
            }
        } else {
            for pkt in ip_batch.drain(..) {
                let Some(peer_idx) = route_ip_to_peer_fast(&snap.peers, &pkt) else {
                    continue;
                };
                let peer = &snap.peers[peer_idx];
                if let Some(kp) = peer.current.as_ref()
                    && !kp.is_expired()
                    && let Some(addr) = peer.active_addr
                    && snap.udp.supports_addr(addr)
                {
                    match encrypt_transport_into(
                        kp,
                        &pkt,
                        peer.reserved,
                        &peer.activity,
                        mtu,
                        &obf,
                        &mut rng,
                        &mut wire_bufs[wire_count],
                    ) {
                        Ok(true) => {
                            wire_addrs.push(addr);
                            wire_count += 1;
                            peer.activity.note_sent(now_sec);
                            if kp.should_rekey() {
                                kp.rekey_needed.store(true, Ordering::Relaxed);
                                if !kp.rekey_notified.swap(true, Ordering::Relaxed)
                                    && ctrl_tx.try_send(CtrlEvent::NeedRekey(peer_idx)).is_err()
                                {
                                    kp.rekey_notified.store(false, Ordering::Relaxed);
                                }
                            }
                        }
                        Ok(false) => {
                            let _ = stage_tx.try_send((peer_idx, pkt));
                        }
                        Err(_) => {}
                    }
                } else {
                    let _ = stage_tx.try_send((peer_idx, pkt));
                }
            }
        }

        if wire_count > 0 {
            #[cfg(target_os = "linux")]
            send_udp_batch(
                &snap.udp,
                &wire_bufs[..wire_count],
                &wire_addrs[..wire_count],
                &mut scratch_addrs,
            )
            .await;
            #[cfg(not(target_os = "linux"))]
            send_udp_batch(
                &snap.udp,
                &wire_bufs[..wire_count],
                &wire_addrs[..wire_count],
            )
            .await;
        }
    }
}

/// Processes one incoming UDP datagram on the RX fast path:
/// - Computes AWG 3.x HPK ChaCha20 header keystream ONCE (`hdr_mask[16]`) instead of twice.
/// - Forwards candidate Response/Cookie packets to Control when `any_pending_hs` is active
///   without blocking Transport fallthrough (preserving `random_trailers = true` collision safety).
/// - Decrypts Transport in-place, enforces RFC 6479 replay + global RPF, and dispatches to L3/stack.
fn handle_rx_datagram(
    raw: &mut [u8],
    src_addr: SocketAddr,
    snap: &DataPlaneSnapshot,
    obf: &AwgObfConfig,
    inbound_disp: &L3Dispatcher,
    ctrl_tx: &mpsc::Sender<CtrlEvent>,
) {
    if raw.len() < MSG_TRANSPORT_MIN_SIZE {
        return;
    }

    let mut hdr_mask = [0u8; MSG_TRANSPORT_HEADER_SIZE];
    let has_hpk = obf.header_protection_key.is_some();
    if has_hpk && let Some(mut c) = obf.init_header_cipher(raw) {
        c.apply_keystream(&mut hdr_mask);
    }
    let type_hash = [hdr_mask[0], hdr_mask[1], hdr_mask[2], hdr_mask[3]];

    if snap.any_pending_hs {
        let maybe_resp = obf.probe_type(raw, WgMsgKind::Response, type_hash, snap.has_reserved);
        let maybe_cookie = !obf.disable_cookies
            && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, snap.has_reserved);
        if maybe_resp || maybe_cookie {
            let _ = ctrl_tx.try_send(CtrlEvent::HandshakePacket {
                raw: raw.to_vec(),
                src_addr,
            });
        }
    }

    if !obf.probe_type(raw, WgMsgKind::Transport, type_hash, snap.has_reserved) {
        return;
    }

    let padding = obf.s4;
    if has_hpk {
        let hdr = &mut raw[padding..padding + MSG_TRANSPORT_HEADER_SIZE];
        for i in 0..MSG_TRANSPORT_HEADER_SIZE {
            hdr[i] ^= hdr_mask[i];
        }
    }
    let msg = &mut raw[padding..];

    for (peer_idx, peer) in snap.peers.iter().enumerate() {
        if let Some((maybe_ip, need_rekey)) = decrypt_transport_with_entry(peer, msg, padding) {
            if peer.active_addr != Some(src_addr)
                && !peer.roam_notified.swap(true, Ordering::Relaxed)
                && ctrl_tx
                    .try_send(CtrlEvent::PeerRoamed { peer_idx, src_addr })
                    .is_err()
            {
                peer.roam_notified.store(false, Ordering::Relaxed);
            }
            if let Some(ip_pkt) = maybe_ip
                && route_src_ip_to_peer_fast(&snap.peers, &ip_pkt) == Some(peer_idx)
            {
                inbound_disp.dispatch(ip_pkt);
            }
            if need_rekey
                && ctrl_tx.try_send(CtrlEvent::NeedRekey(peer_idx)).is_err()
                && let Some(cur) = peer.current.as_ref()
            {
                cur.rekey_notified.store(false, Ordering::Relaxed);
            }
            return;
        }
    }
}

/// Dedicated RX worker task: drains incoming UDP packets in batches of up to 64 via Linux
/// `recvmmsg` and runs Transport AEAD decryption (parallelized across `WgCryptoPool` on
/// multi-core hosts) + ordered replay/L3 dispatch in parallel with `run_tx_worker`.
async fn run_rx_worker(
    mut snap_rx: watch::Receiver<Arc<DataPlaneSnapshot>>,
    ctrl_tx: mpsc::Sender<CtrlEvent>,
    inbound_disp: L3Dispatcher,
    obf: AwgObfConfig,
    mtu: usize,
) {
    let obf = Arc::new(obf);
    let mut snap = snap_rx.borrow_and_update().clone();
    #[cfg(target_os = "linux")]
    let mut rx_bufs = {
        let max_pad = obf.s4.max(obf.s2).max(obf.s3);
        let pkt_cap = (mtu + max_pad + 512).clamp(2560, 65_536);
        RxBatchBuffers::new(pkt_cap)
    };
    #[cfg(not(target_os = "linux"))]
    let mut udp_buf_v4 =
        vec![0u8; (mtu + obf.s4.max(obf.s2).max(obf.s3) + 512).clamp(4096, 65_536)];
    #[cfg(not(target_os = "linux"))]
    let mut udp_buf_v6 = vec![0u8; udp_buf_v4.len()];

    loop {
        #[cfg(target_os = "linux")]
        {
            tokio::select! {
                changed = snap_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    snap = snap_rx.borrow_and_update().clone();
                }
                res = wait_readable_opt(snap.udp.v4.as_deref()) => {
                    if res.is_err() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    if snap_rx.has_changed().unwrap_or(false) {
                        snap = snap_rx.borrow_and_update().clone();
                    }
                    if let Some(sock) = snap.udp.v4.clone() {
                        for _ in 0..8 {
                            match sock.try_io(Interest::READABLE, || recvmmsg_raw(sock.as_raw_fd(), &mut rx_bufs)) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if snap_rx.has_changed().unwrap_or(false) {
                                        snap = snap_rx.borrow_and_update().clone();
                                    }
                                    process_rx_batch(
                                        &mut rx_bufs,
                                        n,
                                        &snap,
                                        &obf,
                                        &inbound_disp,
                                        &ctrl_tx,
                                    );
                                    if !snap.udp.v4.as_ref().is_some_and(|s| Arc::ptr_eq(s, &sock)) {
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    break;
                                }
                            }
                        }
                    }
                }
                res = wait_readable_opt(snap.udp.v6.as_deref()) => {
                    if res.is_err() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    if snap_rx.has_changed().unwrap_or(false) {
                        snap = snap_rx.borrow_and_update().clone();
                    }
                    if let Some(sock) = snap.udp.v6.clone() {
                        for _ in 0..8 {
                            match sock.try_io(Interest::READABLE, || recvmmsg_raw(sock.as_raw_fd(), &mut rx_bufs)) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if snap_rx.has_changed().unwrap_or(false) {
                                        snap = snap_rx.borrow_and_update().clone();
                                    }
                                    process_rx_batch(
                                        &mut rx_bufs,
                                        n,
                                        &snap,
                                        &obf,
                                        &inbound_disp,
                                        &ctrl_tx,
                                    );
                                    if !snap.udp.v6.as_ref().is_some_and(|s| Arc::ptr_eq(s, &sock)) {
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            tokio::select! {
                changed = snap_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    snap = snap_rx.borrow_and_update().clone();
                }
                recv_res = recv_udp_opt(snap.udp.v4.as_deref(), &mut udp_buf_v4) => {
                    match recv_res {
                        Ok((n, src_addr)) => {
                            if snap_rx.has_changed().unwrap_or(false) {
                                snap = snap_rx.borrow_and_update().clone();
                            }
                            handle_rx_datagram(
                                &mut udp_buf_v4[..n],
                                src_addr,
                                &snap,
                                &obf,
                                &inbound_disp,
                                &ctrl_tx,
                            );
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                recv_res = recv_udp_opt(snap.udp.v6.as_deref(), &mut udp_buf_v6) => {
                    match recv_res {
                        Ok((n, src_addr)) => {
                            if snap_rx.has_changed().unwrap_or(false) {
                                snap = snap_rx.borrow_and_update().clone();
                            }
                            handle_rx_datagram(
                                &mut udp_buf_v6[..n],
                                src_addr,
                                &snap,
                                &obf,
                                &inbound_disp,
                                &ctrl_tx,
                            );
                        }
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_wg_control(
    tag: String,
    local_priv: [u8; 32],
    local_pub: [u8; 32],
    mtu: usize,
    obf: AwgObfConfig,
    dial_opts: DialOptions,
    mut udp: UdpPair,
    mut peers: Vec<PeerState>,
    shared_peers: Arc<StdRwLock<Vec<PeerConfig>>>,
    snap_tx: watch::Sender<Arc<DataPlaneSnapshot>>,
    mut stage_rx: mpsc::Receiver<(usize, Vec<u8>)>,
    mut ctrl_rx: mpsc::Receiver<CtrlEvent>,
    net_epoch: Arc<AtomicU32>,
    swap_epoch: Arc<AtomicU32>,
    net_change: Arc<Notify>,
    mut seen_epoch: u32,
    mut seen_swap_epoch: u32,
    start_instant: Instant,
) {
    let local_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &local_pub);
    let mut has_reserved = obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());
    let mut clock = Tai64nClock::new();
    let mut rng = FastCsprng::new();
    let cps_counter = AtomicU32::new(0);
    let mut dns_tasks: tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)> =
        tokio::task::JoinSet::new();
    let mut hs_emit_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Pin and enable the Notify waiter ONCE outside the control loop (zero lock churn).
    let mut net_notified = Box::pin(net_change.notified());
    net_notified.as_mut().enable();

    loop {
        while hs_emit_tasks.try_join_next().is_some() {}

        let cur_epoch = net_epoch.load(Ordering::Acquire);
        let cur_swap_epoch = swap_epoch.load(Ordering::Acquire);
        if cur_epoch != seen_epoch || cur_swap_epoch != seen_swap_epoch {
            net_notified.set(net_change.notified());
            net_notified.as_mut().enable();
            let cur_epoch = net_epoch.load(Ordering::Acquire);
            let cur_swap_epoch = swap_epoch.load(Ordering::Acquire);
            let net_changed = cur_epoch != seen_epoch;
            let swapped = cur_swap_epoch != seen_swap_epoch;
            seen_epoch = cur_epoch;
            seen_swap_epoch = cur_swap_epoch;
            hs_emit_tasks.abort_all();
            dns_tasks = tokio::task::JoinSet::new();
            let mut peer0_was_active_before_swap = false;

            if swapped {
                let (updated, fresh_swap_epoch) = {
                    let guard = shared_peers.read().unwrap_or_else(|e| e.into_inner());
                    (guard.clone(), swap_epoch.load(Ordering::Acquire))
                };
                seen_swap_epoch = fresh_swap_epoch;
                if let (Some(new_cfg), Some(peer)) = (updated.first(), peers.first_mut()) {
                    let was_active = peer.current.is_some()
                        || peer.pending_hs.is_some()
                        || peer.rehandshake_on_dns
                        || !peer.staged.is_empty()
                        || peer.next_persistent_keepalive.is_some();
                    peer0_was_active_before_swap = was_active;
                    let pub_changed = peer.cfg.public_key != new_cfg.public_key;
                    peer.cfg = new_cfg.clone();
                    if pub_changed && let Ok(ss) = x25519_shared(&local_priv, &peer.cfg.public_key)
                    {
                        peer.precomputed_ss = ss;
                        peer.mac1_key = blake2s256_pair(WG_LABEL_MAC1, &peer.cfg.public_key);
                        peer.cookie_key = blake2s256_pair(WG_LABEL_COOKIE, &peer.cfg.public_key);
                    }
                    peer.resolved_addrs = match &peer.cfg.endpoint_target {
                        TargetAddr::Ip(sa) => vec![*sa],
                        TargetAddr::Domain(h, p) => h
                            .trim()
                            .trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse::<IpAddr>()
                            .ok()
                            .map(|ip| vec![SocketAddr::new(ip, *p)])
                            .unwrap_or_default(),
                    };
                    peer.addr_idx = 0;
                    peer.dns_in_flight = false;
                    peer.rehandshake_on_dns = false;
                    peer.dns_backoff = Duration::from_secs(1);
                    peer.next_dns_retry = None;
                    peer.current = None;
                    peer.previous = None;
                    peer.pending_hs = None;
                    peer.cookie = None;
                    peer.hs_attempts = 0;
                    peer.max_hs_attempts = rng.pick_range(obf.max_handshake_attempts).max(1);
                }
                has_reserved =
                    obf.reserved.is_some() || peers.iter().any(|p| p.cfg.reserved.is_some());
                publish_snapshot(&snap_tx, &udp, &peers, &obf);

                if !net_changed {
                    if let Some(peer) = peers.first_mut() {
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                            schedule_peer_dns(0, peer, &dial_opts, &mut dns_tasks);
                        }
                        if peer0_was_active_before_swap {
                            if peer.current_addr(&udp).is_none() {
                                peer.rehandshake_on_dns = true;
                            } else {
                                let _ = initiate_peer_handshake(
                                    &tag,
                                    &udp,
                                    0,
                                    &mut peers,
                                    &local_pub,
                                    &obf,
                                    &dial_opts,
                                    &mut clock,
                                    &cps_counter,
                                    &mut dns_tasks,
                                    &mut hs_emit_tasks,
                                    &snap_tx,
                                )
                                .await;
                            }
                        }
                    }
                    for (peer_idx, peer) in peers.iter_mut().enumerate().skip(1) {
                        if peer.dns_in_flight {
                            peer.dns_in_flight = false;
                            if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                                schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                            }
                        }
                    }
                }
            }

            if net_changed {
                match UdpPair::bind(&dial_opts) {
                    Ok(fresh_udp) => {
                        udp = fresh_udp;
                        log::info!("WG '{tag}': rebound UDP sockets after network change");
                    }
                    Err(e) => {
                        log::warn!(
                            "WG '{tag}': UDP rebind after network change failed: {e:#}; keeping existing sockets"
                        );
                    }
                }
                publish_snapshot(&snap_tx, &udp, &peers, &obf);
                let peer_count = peers.len();
                for peer_idx in 0..peer_count {
                    let was_active = {
                        let peer = &mut peers[peer_idx];
                        peer.dns_in_flight = false;
                        peer.dns_backoff = Duration::from_secs(1);
                        peer.next_dns_retry = None;
                        let active = (peer_idx == 0 && peer0_was_active_before_swap)
                            || peer.current.is_some()
                            || peer.pending_hs.is_some()
                            || peer.rehandshake_on_dns
                            || !peer.staged.is_empty()
                            || peer.next_persistent_keepalive.is_some();
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                            schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                        }
                        if active {
                            peer.pending_hs = None;
                            peer.hs_attempts = 0;
                            peer.max_hs_attempts =
                                rng.pick_range(obf.max_handshake_attempts).max(1);
                        }
                        active
                    };
                    if was_active {
                        if peers[peer_idx].current_addr(&udp).is_none() {
                            peers[peer_idx].rehandshake_on_dns = true;
                        } else {
                            let _ = initiate_peer_handshake(
                                &tag,
                                &udp,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                    }
                }
                publish_snapshot(&snap_tx, &udp, &peers, &obf);
            }
            continue;
        }

        tokio::select! {
            _ = &mut net_notified => {
                net_notified.set(net_change.notified());
                net_notified.as_mut().enable();
            }
            maybe_staged = stage_rx.recv() => {
                let Some((peer_idx, pkt)) = maybe_staged else {
                    break;
                };
                if peer_idx < peers.len() {
                    let now_sec = elapsed_sec_nonzero(start_instant);
                    handle_staged_outbound_packet(
                        &tag,
                        &udp,
                        peer_idx,
                        &mut peers,
                        pkt,
                        &local_pub,
                        mtu,
                        &obf,
                        &dial_opts,
                        &mut clock,
                        &mut rng,
                        &cps_counter,
                        &mut dns_tasks,
                        &mut hs_emit_tasks,
                        &snap_tx,
                        now_sec,
                    )
                    .await;
                }
            }
            maybe_ctrl = ctrl_rx.recv() => {
                let Some(ev) = maybe_ctrl else {
                    break;
                };
                let now_sec = elapsed_sec_nonzero(start_instant);
                match ev {
                    CtrlEvent::HandshakePacket { raw, src_addr } => {
                        process_handshake_udp_packet(
                            &tag,
                            &udp,
                            &raw,
                            src_addr,
                            &local_priv,
                            &local_mac1_key,
                            mtu,
                            &obf,
                            has_reserved,
                            &mut peers,
                            &mut rng,
                            &snap_tx,
                            now_sec,
                        )
                        .await;
                    }
                    CtrlEvent::NeedRekey(peer_idx) => {
                        if peer_idx < peers.len() {
                            trigger_rekey_if_needed(
                                &tag,
                                &udp,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                            if peers[peer_idx].pending_hs.is_none()
                                && let Some(kp) = peers[peer_idx].current.as_ref()
                            {
                                kp.rekey_notified.store(false, Ordering::Relaxed);
                            }
                        }
                    }
                    CtrlEvent::PeerRoamed { peer_idx, src_addr } => {
                        if let Some(peer) = peers.get_mut(peer_idx)
                            && peer.current_addr(&udp) != Some(src_addr)
                        {
                            peer.set_active_addr(src_addr);
                            publish_snapshot(&snap_tx, &udp, &peers, &obf);
                        }
                    }
                }
            }
            Some(Ok((peer_idx, dns_res))) = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                if peer_idx < peers.len() {
                    peers[peer_idx].dns_in_flight = false;
                    match dns_res {
                        Ok(addrs) => {
                            let compat: Vec<SocketAddr> = addrs
                                .into_iter()
                                .filter(|&a| udp.supports_addr(a))
                                .collect();
                            if !compat.is_empty() {
                                let (want_rehs, addr_obsolete, needs_hs, has_work) = {
                                    let peer = &mut peers[peer_idx];
                                    let prev_addr = peer.current_addr(&udp);
                                    peer.resolved_addrs = compat;
                                    peer.addr_idx = 0;
                                    peer.dns_backoff = Duration::from_secs(1);
                                    peer.next_dns_retry = None;
                                    let want_rehs = std::mem::take(&mut peer.rehandshake_on_dns);
                                    let addr_obsolete = peer.pending_hs.is_some()
                                        && prev_addr.is_none_or(|a| !peer.resolved_addrs.contains(&a));
                                    let needs_hs = peer.needs_handshake();
                                    let has_work = !peer.staged.is_empty()
                                        || peer.next_persistent_keepalive.is_some();
                                    (want_rehs, addr_obsolete, needs_hs, has_work)
                                };
                                publish_snapshot(&snap_tx, &udp, &peers, &obf);

                                if addr_obsolete {
                                    peers[peer_idx].pending_hs = None;
                                    peers[peer_idx].hs_attempts = 0;
                                    peers[peer_idx].max_hs_attempts =
                                        rng.pick_range(obf.max_handshake_attempts).max(1);
                                    let _ = initiate_peer_handshake(
                                        &tag,
                                        &udp,
                                        peer_idx,
                                        &mut peers,
                                        &local_pub,
                                        &obf,
                                        &dial_opts,
                                        &mut clock,
                                        &cps_counter,
                                        &mut dns_tasks,
                                        &mut hs_emit_tasks,
                                        &snap_tx,
                                    )
                                    .await;
                                } else if want_rehs || has_work {
                                    if want_rehs || needs_hs {
                                        if peers[peer_idx].pending_hs.is_none() {
                                            peers[peer_idx].hs_attempts = 0;
                                            peers[peer_idx].max_hs_attempts =
                                                rng.pick_range(obf.max_handshake_attempts).max(1);
                                            let _ = initiate_peer_handshake(
                                                &tag,
                                                &udp,
                                                peer_idx,
                                                &mut peers,
                                                &local_pub,
                                                &obf,
                                                &dial_opts,
                                                &mut clock,
                                                &cps_counter,
                                                &mut dns_tasks,
                                                &mut hs_emit_tasks,
                                                &snap_tx,
                                            )
                                            .await;
                                        }
                                    } else if let Some(addr) = peers[peer_idx].current_addr(&udp) {
                                        let now_sec = elapsed_sec_nonzero(start_instant);
                                        while let Some(staged_pkt) = peers[peer_idx].staged.pop_front() {
                                            if let Ok(Some(wire)) = peers[peer_idx]
                                                .encrypt_transport_with_rng(
                                                    &staged_pkt,
                                                    mtu,
                                                    &obf,
                                                    &mut rng,
                                                    now_sec,
                                                )
                                            {
                                                let _ = udp.send_to(&wire, addr).await;
                                            }
                                        }
                                    }
                                }
                            } else {
                                let peer = &mut peers[peer_idx];
                                log::warn!("WG '{tag}': DNS returned no compatible addresses for {}", peer.cfg.endpoint_target);
                                peer.next_dns_retry = Some(Instant::now() + peer.dns_backoff);
                                peer.dns_backoff = (peer.dns_backoff * 2).min(Duration::from_secs(15));
                            }
                        }
                        Err(e) => {
                            let peer = &mut peers[peer_idx];
                            log::warn!("WG '{tag}': DNS resolve failed for {}: {e:#}", peer.cfg.endpoint_target);
                            peer.next_dns_retry = Some(Instant::now() + peer.dns_backoff);
                            peer.dns_backoff = (peer.dns_backoff * 2).min(Duration::from_secs(15));
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let now_sec = elapsed_sec_nonzero(start_instant);
                let mut snap_dirty = false;
                let peer_count = peers.len();
                for peer_idx in 0..peer_count {
                    // 1. Handshake retransmission while waiting for response
                    let hs_action = {
                        let peer = &peers[peer_idx];
                        if peer.pending_hs.is_some()
                            && let Some(last_sent) = peer.last_hs_sent
                            && now.duration_since(last_sent) >= peer.hs_retry_delay
                        {
                            if peer.hs_attempts >= peer.max_hs_attempts {
                                1u8
                            } else {
                                2u8
                            }
                        } else if peer.pending_hs.is_none()
                            && (!peer.staged.is_empty() || peer.rekey_requested())
                            && peer.current_addr(&udp).is_none()
                        {
                            3u8
                        } else if peer.pending_hs.is_none()
                            && peer.rekey_requested()
                            && peer.current_addr(&udp).is_some()
                        {
                            4u8
                        } else {
                            0u8
                        }
                    };
                    match hs_action {
                        1 => {
                            let peer = &mut peers[peer_idx];
                            log::warn!("WG '{tag}': handshake attempts exhausted for peer {}", peer.cfg.endpoint_target);
                            peer.pending_hs = None;
                            peer.staged.clear();
                            peer.hs_attempts = 0;
                            if let Some(kp) = peer.current.as_ref() {
                                kp.rekey_triggered.store(false, Ordering::Relaxed);
                                kp.rekey_notified.store(false, Ordering::Relaxed);
                            }
                            if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _)) {
                                peer.resolved_addrs.clear();
                                peer.addr_idx = 0;
                            }
                            snap_dirty = true;
                        }
                        2 => {
                            peers[peer_idx].hs_attempts += 1;
                            peers[peer_idx].rotate_addr();
                            if matches!(
                                peers[peer_idx].cfg.endpoint_target,
                                TargetAddr::Domain(_, _)
                            ) && peers[peer_idx].hs_attempts.is_multiple_of(3)
                            {
                                schedule_peer_dns(
                                    peer_idx,
                                    &mut peers[peer_idx],
                                    &dial_opts,
                                    &mut dns_tasks,
                                );
                            }
                            let _ = initiate_peer_handshake(
                                &tag,
                                &udp,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        3 => {
                            schedule_peer_dns(peer_idx, &mut peers[peer_idx], &dial_opts, &mut dns_tasks);
                        }
                        4 => {
                            trigger_rekey_if_needed(
                                &tag,
                                &udp,
                                peer_idx,
                                &mut peers,
                                &local_pub,
                                &obf,
                                &dial_opts,
                                &mut clock,
                                &cps_counter,
                                &mut dns_tasks,
                                &mut hs_emit_tasks,
                                &snap_tx,
                            )
                            .await;
                        }
                        _ => {}
                    }

                    // 1b. Poll due post-flap DNS retries even while `pending_hs` is active
                    {
                        let peer = &mut peers[peer_idx];
                        if matches!(peer.cfg.endpoint_target, TargetAddr::Domain(_, _))
                            && !peer.dns_in_flight
                            && peer.next_dns_retry.is_some_and(|t| now >= t)
                            && (peer.pending_hs.is_some() || peer.current_addr(&udp).is_none())
                        {
                            schedule_peer_dns(peer_idx, peer, &dial_opts, &mut dns_tasks);
                        }
                    }

                    // 2. Passive keepalive after receiving data without sending a reply
                    {
                        let peer = &mut peers[peer_idx];
                        if peer.activity.needs_passive_ka.load(Ordering::Relaxed) {
                            if let Some(deadline) = peer.keepalive_deadline {
                                if now >= deadline {
                                    let last_sent =
                                        peer.activity.last_any_sent_sec.load(Ordering::Relaxed);
                                    let ka_secs = peer.passive_ka_interval_secs.max(1);
                                    let idle_secs = if last_sent == 0 {
                                        u64::MAX
                                    } else {
                                        u64::from(now_sec.saturating_sub(last_sent))
                                    };
                                    if last_sent != 0 && idle_secs < ka_secs {
                                        let rem = ka_secs.saturating_sub(idle_secs).max(1);
                                        peer.keepalive_deadline =
                                            Some(now + Duration::from_secs(rem));
                                    } else {
                                        peer.keepalive_deadline = None;
                                        peer.activity
                                            .needs_passive_ka
                                            .store(false, Ordering::Relaxed);
                                        if let Some(addr) = peer.current_addr(&udp)
                                            && let Ok(Some(ka)) = peer.encrypt_transport_with_rng(
                                                &[],
                                                mtu,
                                                &obf,
                                                &mut rng,
                                                now_sec,
                                            )
                                        {
                                            let _ = udp.send_to(&ka, addr).await;
                                        }
                                    }
                                }
                            } else {
                                let ka_secs = u64::from(rng.pick_range(obf.keepalive_timeout).max(1));
                                peer.passive_ka_interval_secs = ka_secs;
                                peer.keepalive_deadline = Some(now + Duration::from_secs(ka_secs));
                            }
                        } else {
                            peer.keepalive_deadline = None;
                        }
                    }

                    // 3. Persistent keepalive (and proactive rekey while idle)
                    let pk_due = peers[peer_idx]
                        .next_persistent_keepalive
                        .is_some_and(|deadline| now >= deadline);
                    if pk_due {
                        let last_sent = peers[peer_idx]
                            .activity
                            .last_any_sent_sec
                            .load(Ordering::Relaxed);
                        let idle_secs = if last_sent == 0 {
                            u64::MAX
                        } else {
                            u64::from(now_sec.saturating_sub(last_sent))
                        };
                        let interval_secs = peers[peer_idx].persistent_ka_interval_secs.max(1);
                        if last_sent != 0 && idle_secs < interval_secs {
                            let rem = interval_secs.saturating_sub(idle_secs).max(1);
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(rem));
                        } else if peers[peer_idx].needs_handshake() {
                            if peers[peer_idx].pending_hs.is_none() {
                                let _ = initiate_peer_handshake(
                                    &tag,
                                    &udp,
                                    peer_idx,
                                    &mut peers,
                                    &local_pub,
                                    &obf,
                                    &dial_opts,
                                    &mut clock,
                                    &cps_counter,
                                    &mut dns_tasks,
                                    &mut hs_emit_tasks,
                                    &snap_tx,
                                )
                                .await;
                            }
                            let secs = u64::from(
                                rng.pick_range(peers[peer_idx].cfg.persistent_keepalive).max(1),
                            );
                            peers[peer_idx].persistent_ka_interval_secs = secs;
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(secs));
                        } else if let Some(addr) = peers[peer_idx].current_addr(&udp) {
                            if let Ok(Some(ka)) = peers[peer_idx]
                                .encrypt_transport_with_rng(&[], mtu, &obf, &mut rng, now_sec)
                            {
                                let _ = udp.send_to(&ka, addr).await;
                            }
                            if peers[peer_idx].should_rekey() {
                                trigger_rekey_if_needed(
                                    &tag,
                                    &udp,
                                    peer_idx,
                                    &mut peers,
                                    &local_pub,
                                    &obf,
                                    &dial_opts,
                                    &mut clock,
                                    &cps_counter,
                                    &mut dns_tasks,
                                    &mut hs_emit_tasks,
                                    &snap_tx,
                                )
                                .await;
                            }
                        } else {
                            schedule_peer_dns(peer_idx, &mut peers[peer_idx], &dial_opts, &mut dns_tasks);
                            let secs = u64::from(
                                rng.pick_range(peers[peer_idx].cfg.persistent_keepalive).max(1),
                            );
                            peers[peer_idx].persistent_ka_interval_secs = secs;
                            peers[peer_idx].next_persistent_keepalive =
                                Some(now + Duration::from_secs(secs));
                        }
                    }

                    // 4. Expire stale previous keypair
                    if let Some(prev) = &peers[peer_idx].previous
                        && prev.created.elapsed() >= prev.reject_after
                    {
                        peers[peer_idx].previous = None;
                        snap_dirty = true;
                    }
                }
                if snap_dirty {
                    publish_snapshot(&snap_tx, &udp, &peers, &obf);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_handshake_udp_packet(
    tag: &str,
    udp: &UdpPair,
    raw: &[u8],
    src_addr: SocketAddr,
    local_priv: &[u8; 32],
    local_mac1_key: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    has_reserved: bool,
    peers: &mut [PeerState],
    rng: &mut FastCsprng,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    now_sec: u32,
) -> bool {
    if raw.len() < MSG_TRANSPORT_MIN_SIZE {
        return false;
    }
    let mut type_hash = [0u8; 4];
    if let Some(mut c) = obf.init_header_cipher(raw) {
        c.apply_keystream(&mut type_hash);
    }

    if obf.probe_type(raw, WgMsgKind::Response, type_hash, has_reserved) {
        let mut resp_copy = [0u8; MSG_RESPONSE_SIZE];
        obf.decrypt_fixed_copy(raw, obf.s2, &mut resp_copy);
        for peer_idx in 0..peers.len() {
            if peers[peer_idx].consume_handshake_response(
                local_priv,
                local_mac1_key,
                &resp_copy,
                obf,
            ) {
                peers[peer_idx].set_active_addr(src_addr);
                peers[peer_idx].activity.note_recv(false);
                // Publish new session keypair BEFORE sending staged packets or initial keepalive
                // so the RX worker is guaranteed to recognize immediate peer replies.
                publish_snapshot(snap_tx, udp, peers, obf);
                log::debug!(
                    "{} '{}': handshake established with {src_addr}",
                    if obf.header_protection_key.is_some() {
                        "AWG3"
                    } else {
                        "WG"
                    },
                    tag
                );
                let peer = &mut peers[peer_idx];
                if peer.staged.is_empty() {
                    if let Ok(Some(ka)) =
                        peer.encrypt_transport_with_rng(&[], mtu, obf, rng, now_sec)
                    {
                        let _ = udp.send_to(&ka, src_addr).await;
                    }
                } else {
                    while let Some(staged_pkt) = peer.staged.pop_front() {
                        if let Ok(Some(wire)) =
                            peer.encrypt_transport_with_rng(&staged_pkt, mtu, obf, rng, now_sec)
                        {
                            let _ = udp.send_to(&wire, src_addr).await;
                        }
                    }
                }
                return true;
            }
        }
    }

    if !obf.disable_cookies && obf.probe_type(raw, WgMsgKind::Cookie, type_hash, has_reserved) {
        let mut cookie_copy = [0u8; MSG_COOKIE_REPLY_SIZE];
        obf.decrypt_fixed_copy(raw, obf.s3, &mut cookie_copy);
        for peer in peers.iter_mut() {
            if peer.consume_cookie_reply(&cookie_copy, obf.disable_cookies) {
                log::debug!("WG '{tag}': received cookie reply from {src_addr}");
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn process_incoming_udp_packet(
    tag: &str,
    udp: &UdpPair,
    raw: &mut [u8],
    src_addr: SocketAddr,
    local_priv: &[u8; 32],
    local_pub: &[u8; 32],
    local_mac1_key: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    has_reserved: bool,
    dial_opts: &DialOptions,
    peers: &mut [PeerState],
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    inbound_disp: &L3Dispatcher,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<()>,
) {
    let start_instant = Instant::now();
    let snap = build_snapshot(udp, peers, obf);
    let (snap_tx, _snap_rx) = watch::channel(Arc::clone(&snap));
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel(16);
    handle_rx_datagram(raw, src_addr, &snap, obf, inbound_disp, &ctrl_tx);
    let mut rng = FastCsprng::new();
    let now_sec = elapsed_sec_nonzero(start_instant);
    while let Ok(ev) = ctrl_rx.try_recv() {
        match ev {
            CtrlEvent::HandshakePacket {
                raw: hs_raw,
                src_addr: sa,
            } => {
                let _ = process_handshake_udp_packet(
                    tag,
                    udp,
                    &hs_raw,
                    sa,
                    local_priv,
                    local_mac1_key,
                    mtu,
                    obf,
                    has_reserved,
                    peers,
                    &mut rng,
                    &snap_tx,
                    now_sec,
                )
                .await;
            }
            CtrlEvent::PeerRoamed {
                peer_idx,
                src_addr: sa,
            } => {
                if let Some(p) = peers.get_mut(peer_idx) {
                    p.set_active_addr(sa);
                }
            }
            CtrlEvent::NeedRekey(peer_idx) => {
                if peer_idx < peers.len() {
                    trigger_rekey_if_needed(
                        tag,
                        udp,
                        peer_idx,
                        peers,
                        local_pub,
                        obf,
                        dial_opts,
                        clock,
                        cps_counter,
                        dns_tasks,
                        hs_emit_tasks,
                        &snap_tx,
                    )
                    .await;
                }
            }
        }
    }
}

fn schedule_peer_dns(
    peer_idx: usize,
    peer: &mut PeerState,
    dial_opts: &DialOptions,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
) {
    if peer.dns_in_flight {
        return;
    }
    if let Some(next_try) = peer.next_dns_retry
        && Instant::now() < next_try
    {
        return;
    }
    peer.dns_in_flight = true;
    let target = peer.cfg.endpoint_target.clone();
    let opts = dial_opts.clone();
    dns_tasks.spawn(async move {
        let res = resolve_target_with_opts(&target, &opts).await;
        (peer_idx, res)
    });
}

#[allow(clippy::too_many_arguments)]
async fn trigger_rekey_if_needed(
    tag: &str,
    udp: &UdpPair,
    peer_idx: usize,
    peers: &mut [PeerState],
    local_pub: &[u8; 32],
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<()>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
) {
    if !peers[peer_idx].should_rekey() || peers[peer_idx].pending_hs.is_some() {
        return;
    }
    if initiate_peer_handshake(
        tag,
        udp,
        peer_idx,
        peers,
        local_pub,
        obf,
        dial_opts,
        clock,
        cps_counter,
        dns_tasks,
        hs_emit_tasks,
        snap_tx,
    )
    .await
    .is_ok()
        && peers[peer_idx].pending_hs.is_some()
        && let Some(kp) = peers[peer_idx].current.as_ref()
    {
        kp.rekey_triggered.store(true, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_staged_outbound_packet(
    tag: &str,
    udp: &UdpPair,
    peer_idx: usize,
    peers: &mut [PeerState],
    pkt: Vec<u8>,
    local_pub: &[u8; 32],
    mtu: usize,
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    rng: &mut FastCsprng,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<()>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
    now_sec: u32,
) {
    if peers[peer_idx].needs_handshake() {
        let peer = &mut peers[peer_idx];
        if peer.staged.len() >= MAX_STAGED_PACKETS {
            peer.staged.pop_front();
        }
        peer.staged.push_back(pkt);
        if peer.pending_hs.is_none() {
            peer.hs_attempts = 0;
            peer.max_hs_attempts = rng.pick_range(obf.max_handshake_attempts).max(1);
            let _ = initiate_peer_handshake(
                tag,
                udp,
                peer_idx,
                peers,
                local_pub,
                obf,
                dial_opts,
                clock,
                cps_counter,
                dns_tasks,
                hs_emit_tasks,
                snap_tx,
            )
            .await;
        }
        return;
    }

    let Some(addr) = peers[peer_idx].current_addr(udp) else {
        let peer = &mut peers[peer_idx];
        if peer.staged.len() >= MAX_STAGED_PACKETS {
            peer.staged.pop_front();
        }
        peer.staged.push_back(pkt);
        schedule_peer_dns(peer_idx, peer, dial_opts, dns_tasks);
        return;
    };

    if let Ok(Some(wire)) = peers[peer_idx].encrypt_transport_with_rng(&pkt, mtu, obf, rng, now_sec)
    {
        let _ = udp.send_to(&wire, addr).await;
    }

    if peers[peer_idx].should_rekey() {
        trigger_rekey_if_needed(
            tag,
            udp,
            peer_idx,
            peers,
            local_pub,
            obf,
            dial_opts,
            clock,
            cps_counter,
            dns_tasks,
            hs_emit_tasks,
            snap_tx,
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn initiate_peer_handshake(
    tag: &str,
    udp: &UdpPair,
    peer_idx: usize,
    peers: &mut [PeerState],
    local_pub: &[u8; 32],
    obf: &AwgObfConfig,
    dial_opts: &DialOptions,
    clock: &mut Tai64nClock,
    cps_counter: &AtomicU32,
    dns_tasks: &mut tokio::task::JoinSet<(usize, Result<Vec<SocketAddr>>)>,
    hs_emit_tasks: &mut tokio::task::JoinSet<()>,
    snap_tx: &watch::Sender<Arc<DataPlaneSnapshot>>,
) -> Result<()> {
    let Some(addr) = peers[peer_idx].current_addr(udp) else {
        schedule_peer_dns(peer_idx, &mut peers[peer_idx], dial_opts, dns_tasks);
        return Ok(());
    };

    let mut cps_steps = Vec::new();
    let mut total_wait = Duration::ZERO;
    for chain in &obf.ipackets {
        for step in chain.materialize(cps_counter) {
            if let CpsStep::Sleep(d) = step {
                total_wait = total_wait.saturating_add(d);
            }
            cps_steps.push(step);
        }
    }
    let junks = obf.build_junk_packets();
    let init_pkt = peers[peer_idx].build_handshake_initiation(local_pub, clock, obf)?;
    if !total_wait.is_zero() {
        // Account for `<wt N>` delays so retransmit timer does not fire before init leaves.
        peers[peer_idx].hs_retry_delay = peers[peer_idx].hs_retry_delay.saturating_add(total_wait);
    }
    // Publish `any_pending_hs = true` BEFORE sending initiation onto the wire so the RX
    // worker never misses a sub-millisecond loopback/LAN handshake response.
    publish_snapshot(snap_tx, udp, peers, obf);

    if !total_wait.is_zero() {
        let udp_c = udp.clone();
        let tag_c = tag.to_string();
        hs_emit_tasks.spawn(async move {
            for step in cps_steps {
                match step {
                    CpsStep::SendPacket(data) => {
                        let _ = udp_c.send_to(&data, addr).await;
                    }
                    CpsStep::Sleep(dur) => tokio::time::sleep(dur).await,
                }
            }
            for junk in junks {
                let _ = udp_c.send_to(&junk, addr).await;
            }
            if let Err(e) = udp_c.send_to(&init_pkt, addr).await {
                log::warn!("WG '{tag_c}' async handshake send to {addr} failed: {e}");
            }
        });
        return Ok(());
    }

    for step in cps_steps {
        if let CpsStep::SendPacket(data) = step {
            let _ = udp.send_to(&data, addr).await;
        }
    }
    for junk in junks {
        let _ = udp.send_to(&junk, addr).await;
    }
    udp.send_to(&init_pkt, addr)
        .await
        .with_context(|| format!("WG '{tag}' failed to send handshake initiation to {addr}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::ChaCha20Poly1305;

    use crate::ip_stack::{build_ipv4_udp_packet, ipv4_header_checksum};

    /// Minimal AWG 3.1 responder implementing the exact server side of `amneziawg-go` v3.1
    /// (Noise_IKpsk2 + HeaderProtectionKey ChaCha20 + S1..S4 + H1..H4 ranges + RandomTrailers
    /// + ContentPaddingAddition + PSK) to verify byte-for-byte wire interoperability.
    struct MockAwg31Server {
        server_priv: [u8; 32],
        server_pub: [u8; 32],
        client_pub: [u8; 32],
        psk: [u8; 32],
        obf: AwgObfConfig,
    }

    impl MockAwg31Server {
        fn handle_initiation(
            &self,
            raw_pkt: &mut [u8],
        ) -> Option<(Vec<u8>, ChaCha20Poly1305, ChaCha20Poly1305, u32)> {
            let mut cip = self.obf.init_header_cipher(raw_pkt);
            let mut type_hash = [0u8; 4];
            if let Some(c) = cip.as_mut() {
                c.apply_keystream(&mut type_hash);
            }
            let (msg_size, msg_type, padding) =
                self.obf.classify_incoming(raw_pkt, type_hash, false)?;
            if msg_type != MSG_INITIATION_TYPE {
                return None;
            }
            let msg = &mut raw_pkt[padding..padding + msg_size];
            if let Some(mut c) = cip {
                for i in 0..4 {
                    msg[i] ^= type_hash[i];
                }
                c.apply_keystream(&mut msg[4..msg_size]);
            }

            // Verify MAC1
            let mac1_key = blake2s256_pair(WG_LABEL_MAC1, &self.server_pub);
            let expected_mac1 = blake2s128_mac(&mac1_key, &msg[..116]);
            assert_eq!(&msg[116..132], &expected_mac1);

            let sender_idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
            let mut client_ephem = [0u8; 32];
            client_ephem.copy_from_slice(&msg[8..40]);

            // Noise_IKpsk2 responder consumption
            let (mut ck, mut hash) = initial_noise_state();
            hash = blake2s256_pair(&hash, &self.server_pub);
            hash = blake2s256_pair(&hash, &client_ephem);
            ck = kdf1(&ck, &client_ephem);

            let ss_es = x25519_shared(&self.server_priv, &client_ephem).unwrap();
            let (ck_next, k1) = kdf2(&ck, &ss_es);
            ck = ck_next;

            let mut static_pt = [0u8; 32];
            static_pt.copy_from_slice(&msg[40..72]);
            let mut tag1 = [0u8; 16];
            tag1.copy_from_slice(&msg[72..88]);
            ChaCha20Poly1305::new((&k1).into())
                .decrypt_in_place_detached(
                    (&[0u8; 12]).into(),
                    &hash,
                    &mut static_pt,
                    (&tag1).into(),
                )
                .unwrap();
            assert_eq!(static_pt, self.client_pub);
            hash = blake2s256_pair(&hash, &msg[40..88]);

            let ss_ss = x25519_shared(&self.server_priv, &self.client_pub).unwrap();
            let (ck_next, k2) = kdf2(&ck, &ss_ss);
            ck = ck_next;

            let mut ts_pt = [0u8; 12];
            ts_pt.copy_from_slice(&msg[88..100]);
            let mut tag2 = [0u8; 16];
            tag2.copy_from_slice(&msg[100..116]);
            ChaCha20Poly1305::new((&k2).into())
                .decrypt_in_place_detached((&[0u8; 12]).into(), &hash, &mut ts_pt, (&tag2).into())
                .unwrap();
            hash = blake2s256_pair(&hash, &msg[88..116]);

            // Create MessageResponse
            let srv_ephem = StaticSecret::random_from_rng(OsRng);
            let srv_ephem_pub = PublicKey::from(&srv_ephem).to_bytes();
            let srv_ephem_bytes = srv_ephem.to_bytes();
            hash = blake2s256_pair(&hash, &srv_ephem_pub);
            ck = kdf1(&ck, &srv_ephem_pub);
            ck = kdf1(
                &ck,
                &x25519_shared(&srv_ephem_bytes, &client_ephem).unwrap(),
            );
            ck = kdf1(
                &ck,
                &x25519_shared(&srv_ephem_bytes, &self.client_pub).unwrap(),
            );
            let (ck_next, tau, k3) = kdf3(&ck, &self.psk);
            ck = ck_next;
            hash = blake2s256_pair(&hash, &tau);

            let mut empty = [];
            let empty_tag = ChaCha20Poly1305::new((&k3).into())
                .encrypt_in_place_detached((&[0u8; 12]).into(), &hash, &mut empty)
                .unwrap();
            let _ = blake2s256_pair(&hash, empty_tag.as_slice());

            // Responder derives (recv_key, send_key) = KDF2(ck, "")
            let (recv_key, send_key) = kdf2(&ck, &[]);
            let srv_index: u32 = 0x55aa_1234;
            let trailer_len = if self.obf.random_trailers { 37 } else { 0 };
            let mut wire = vec![0u8; self.obf.s2 + MSG_RESPONSE_SIZE + trailer_len];
            random_bytes(&mut wire[..self.obf.s2]).unwrap();
            let resp = &mut wire[self.obf.s2..self.obf.s2 + MSG_RESPONSE_SIZE];
            let resp_type = pick_range(self.obf.h2);
            resp[0..4].copy_from_slice(&resp_type.to_le_bytes());
            resp[4..8].copy_from_slice(&srv_index.to_le_bytes());
            resp[8..12].copy_from_slice(&sender_idx.to_le_bytes());
            resp[12..44].copy_from_slice(&srv_ephem_pub);
            resp[44..60].copy_from_slice(empty_tag.as_slice());
            let client_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &self.client_pub);
            let resp_mac1 = blake2s128_mac(&client_mac1_key, &resp[..60]);
            resp[60..76].copy_from_slice(&resp_mac1);

            if let Some(mut c) = self.obf.init_header_cipher(&wire) {
                c.apply_keystream(&mut wire[self.obf.s2..self.obf.s2 + MSG_RESPONSE_SIZE]);
            }
            if trailer_len > 0 {
                random_bytes(&mut wire[self.obf.s2 + MSG_RESPONSE_SIZE..]).unwrap();
            }

            Some((
                wire,
                ChaCha20Poly1305::new((&send_key).into()),
                ChaCha20Poly1305::new((&recv_key).into()),
                sender_idx,
            ))
        }
    }

    #[tokio::test]
    async fn awg31_full_handshake_and_udp_echo_with_hpk_trailers_and_padding() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let psk = [0x42u8; 32];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk);
        let hpk = [0x99u8; 32];
        let hpk_b64 = base64::engine::general_purpose::STANDARD.encode(hpk);

        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg",
                "tag": "awg31-test",
                "address": ["10.99.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "jc": 3, "jmin": 30, "jmax": 60,
                "s1": 16, "s2": 20, "s3": 14, "s4": 18,
                "h1": "1000-1050", "h2": "2000-2050", "h3": "3000-3050", "h4": "4000-4050",
                "i1": "<b 0xdeadbeef><r 8>", "i2": "<rc 6><rd 4><c><t>", "i3": "<wt 10>",
                "header_protection_key": "{hpk_b64}",
                "content_padding_addition": "16-48",
                "random_trailers": true,
                "disable_cookies": true,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_pub_b64}",
                    "preshared_key": "{psk_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            srv_addr.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ep = &cfg.endpoints[0];
        let obf = AwgObfConfig::from_endpoint(ep).unwrap();

        let mock = MockAwg31Server {
            server_priv: decode_wg_key(&srv_priv_b64).unwrap(),
            server_pub: decode_wg_key(&srv_pub_b64).unwrap(),
            client_pub: decode_wg_key(&cli_pub_b64).unwrap(),
            psk,
            obf: obf.clone(),
        };

        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut seen_i1 = false;
            let mut junk_and_cps = 0usize;
            let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
            for _ in 0..32 {
                let (n, peer_addr) = srv_sock.recv_from(&mut buf).await.unwrap();
                if n >= 4 && buf[..4] == [0xde, 0xad, 0xbe, 0xef] {
                    seen_i1 = true;
                    junk_and_cps += 1;
                    continue;
                }
                if session.is_none() {
                    if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                        mock.handle_initiation(&mut buf[..n])
                    {
                        srv_sock.send_to(&resp_wire, peer_addr).await.unwrap();
                        session = Some((send_c, recv_c, cli_idx, 0));
                    } else {
                        junk_and_cps += 1;
                    }
                    continue;
                }

                // Handle AWG 3.1 transport packet with HPK + S4 + content_padding_addition
                let (send_c, recv_c, cli_idx, tx_ctr) = session.as_mut().unwrap();
                let mut cip = mock.obf.init_header_cipher(&buf[..n]);
                let mut th = [0u8; 4];
                if let Some(c) = cip.as_mut() {
                    c.apply_keystream(&mut th);
                }
                let Some((_, MSG_TRANSPORT_TYPE, pad)) =
                    mock.obf.classify_incoming(&buf[..n], th, false)
                else {
                    continue;
                };
                let msg = &mut buf[pad..n];
                if let Some(mut c) = cip {
                    for i in 0..4 {
                        msg[i] ^= th[i];
                    }
                    c.apply_keystream(&mut msg[4..MSG_TRANSPORT_HEADER_SIZE]);
                }
                let ctr = u64::from_le_bytes(msg[8..16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                let ct_end = msg.len() - AEAD_TAG_SIZE;
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&msg[ct_end..]);
                recv_c
                    .decrypt_in_place_detached(
                        (&nonce).into(),
                        &[],
                        &mut msg[16..ct_end],
                        (&tag).into(),
                    )
                    .unwrap();
                let plain = &msg[16..ct_end];
                if plain.is_empty() || plain[0] == 0 {
                    continue; // keepalive
                }
                assert!(seen_i1, "server must observe AWG I1 CPS packet before data");
                assert!(
                    junk_and_cps >= 4,
                    "server must observe I1/I2 + Jc junk packets"
                );
                let ip_len = u16::from_be_bytes([plain[2], plain[3]]) as usize;
                // Verify AWG 3.0 content_padding_addition appended trailing zeroes
                assert!(
                    plain.len() > ip_len,
                    "expected AWG 3.0 content padding zeroes"
                );
                let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                let payload = &plain[28..20 + udp_len];
                assert_eq!(payload, b"PING-AWG31");

                // Reply with an AWG 3.1 encrypted UDP echo + trailing zero padding
                let reply_ip =
                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, b"PONG-AWG31", 7)
                        .unwrap();
                let _ = ipv4_header_checksum(&reply_ip[..20]);
                let extra_zeroes = 24;
                let mut wire = vec![0u8; mock.obf.s4 + 16 + reply_ip.len() + extra_zeroes + 16];
                random_bytes(&mut wire[..mock.obf.s4]).unwrap();
                let h = mock.obf.s4;
                wire[h..h + 4].copy_from_slice(&pick_range(mock.obf.h4).to_le_bytes());
                wire[h + 4..h + 8].copy_from_slice(&cli_idx.to_le_bytes());
                wire[h + 8..h + 16].copy_from_slice(&tx_ctr.to_le_bytes());
                wire[h + 16..h + 16 + reply_ip.len()].copy_from_slice(&reply_ip);
                let mut tx_nonce = [0u8; 12];
                tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                *tx_ctr += 1;
                let end = h + 16 + reply_ip.len() + extra_zeroes;
                let t = send_c
                    .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[h + 16..end])
                    .unwrap();
                wire[end..end + 16].copy_from_slice(t.as_slice());
                if let Some(mut c) = mock.obf.init_header_cipher(&wire) {
                    c.apply_keystream(&mut wire[h..h + 16]);
                }
                srv_sock.send_to(&wire, peer_addr).await.unwrap();
                break;
            }
        });

        let ob = WireGuardOutbound::from_endpoint(ep, DialOptions::default()).unwrap();
        let udp = ob
            .dial_udp(&TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                5353,
            )))
            .await
            .unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353));
        udp.send_to(b"PING-AWG31", &target).await.unwrap();

        let mut resp = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("AWG 3.1 echo timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-AWG31");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }

    #[test]
    fn replay_filter_accepts_out_of_order_and_rejects_duplicates() {
        let mut rf = ReplayFilter::new();
        assert!(rf.validate_and_record(0));
        assert!(!rf.validate_and_record(0));
        assert!(rf.validate_and_record(10));
        assert!(rf.validate_and_record(5));
        assert!(!rf.validate_and_record(5));
        assert!(rf.validate_and_record(2050));
        // Regression test (H1): counter 5 is still within 2048 of 2050 and MUST remain
        // rejected as a replay, and MUST NOT alias counter 2053 in block 32.
        assert!(!rf.validate_and_record(5));
        assert!(rf.validate_and_record(2055));
        assert!(rf.validate_and_record(2053));
        assert!(!rf.validate_and_record(2053));
        assert!(!rf.validate_and_record(1)); // outside 2048 window
        assert!(rf.validate_and_record(2049));
        // Large 64-bit counter jump (>= 2^38, catches 32-bit MIPS usize truncation)
        let big = (1u64 << 40) + 5;
        assert!(rf.validate_and_record(big));
        assert!(!rf.validate_and_record(big));
        assert!(rf.validate_and_record(big - 100));
        assert!(!rf.validate_and_record(big - 100));
        assert!(!rf.validate_and_record(2055));
        assert!(!rf.validate_and_record(REJECT_AFTER_MESSAGES));
    }

    #[tokio::test]
    async fn awg31_transport_falls_through_when_random_trailers_h2_collides() {
        // Regression test (M7): a valid transport packet whose random bytes at offset s2
        // happen to decrypt to h2 while a rekey handshake is pending must fail MAC1 on the
        // stack copy and still decrypt cleanly as Transport at offset s4.
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();
        let hpk = [0x77u8; 32];

        let obf = AwgObfConfig {
            s1: 12,
            s2: 14,
            s3: 12,
            s4: 24,
            h1: UintRangeField::range(100, 200),
            h2: UintRangeField::range(0x1000, 0x2000),
            h3: UintRangeField::range(300, 400),
            h4: UintRangeField::single(0x5555),
            header_protection_key: Some(hpk),
            random_trailers: true,
            ..Default::default()
        };

        let pcfg = PeerConfig {
            endpoint_target: TargetAddr::Ip("127.0.0.1:51820".parse().unwrap()),
            public_key: srv_pub,
            preshared_key: [0u8; 32],
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: UintRangeField::single(0),
            reserved: None,
        };
        let mut peer = PeerState::new(&cli_priv, pcfg, &obf).unwrap();
        let session_key = [0x33u8; 32];
        let local_idx = 0x1122_3344;
        peer.current = Some(Arc::new(SessionKeypair {
            local_index: local_idx,
            remote_index: 0x5566_7788,
            send_cipher: AeadCipher::new_chacha20_poly1305(&session_key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&session_key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));
        // Simulate an in-flight rekey handshake so the H2 probe path is active
        peer.pending_hs = Some(PendingHandshake {
            local_index: 0x9999_8888,
            local_ephemeral: [1u8; 32],
            chain_key: [2u8; 32],
            hash: [3u8; 32],
            last_mac1: [4u8; 16],
        });

        let payload_ip = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            &[0xaa; 100],
            1,
        )
        .unwrap();
        let mut wire =
            vec![0u8; obf.s4 + MSG_TRANSPORT_HEADER_SIZE + payload_ip.len() + AEAD_TAG_SIZE];
        random_bytes(&mut wire[..obf.s4]).unwrap();

        // Force bytes at offset `s2` (`14..18`) to XOR with `type_hash` into `0x1500` (inside H2!)
        let mut th = [0u8; 4];
        obf.init_header_cipher(&wire)
            .unwrap()
            .apply_keystream(&mut th);
        let colliding_h2 = 0x1500u32.to_le_bytes();
        for i in 0..4 {
            wire[obf.s2 + i] = colliding_h2[i] ^ th[i];
        }

        // Write valid transport header + ciphertext at offset `s4 = 24`
        let h = obf.s4;
        wire[h..h + 4].copy_from_slice(&0x5555u32.to_le_bytes());
        wire[h + 4..h + 8].copy_from_slice(&local_idx.to_le_bytes());
        wire[h + 8..h + 16].copy_from_slice(&1u64.to_le_bytes());
        wire[h + 16..h + 16 + payload_ip.len()].copy_from_slice(&payload_ip);
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&1u64.to_le_bytes());
        let end = h + 16 + payload_ip.len();
        let tag = ChaCha20Poly1305::new((&session_key).into())
            .encrypt_in_place_detached((&nonce).into(), &[], &mut wire[h + 16..end])
            .unwrap();
        wire[end..end + 16].copy_from_slice(tag.as_slice());
        obf.init_header_cipher(&wire)
            .unwrap()
            .apply_keystream(&mut wire[h..h + 16]);

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let (tx_stack, mut rx_stack) = mpsc::channel(4);
        let disp = L3Dispatcher::standalone(tx_stack);
        let mut peers = vec![peer];
        let mut clock = Tai64nClock::new();
        let cps_ctr = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_tasks = tokio::task::JoinSet::new();
        let local_mac1 = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);

        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire,
            "127.0.0.1:51820".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;

        let delivered = rx_stack
            .try_recv()
            .expect("transport packet must survive H2 collision");
        assert_eq!(delivered, payload_ip);
    }

    #[test]
    fn warp_reserved_bytes_applied_after_mac1_mac2_and_response_verified() {
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_priv = decode_wg_key(&srv_priv_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();
        let reserved = [0xAA, 0xBB, 0xCC];
        let obf = AwgObfConfig::default();

        let mut peer = PeerState::new(
            &cli_priv,
            PeerConfig {
                public_key: srv_pub,
                preshared_key: [0u8; 32],
                endpoint_target: TargetAddr::Ip("127.0.0.1:2408".parse().unwrap()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: Some(reserved),
            },
            &obf,
        )
        .unwrap();
        let cookie = [0x42u8; 16];
        peer.cookie = Some((cookie, Instant::now()));

        let mut clock = Tai64nClock::new();
        let init = peer
            .build_handshake_initiation(&cli_pub, &mut clock, &obf)
            .unwrap();
        assert_eq!(init.len(), MSG_INITIATION_SIZE);
        // Wire bytes [0..4] carry [1, r0, r1, r2]
        assert_eq!(&init[0..4], &[1, 0xAA, 0xBB, 0xCC]);

        // MAC1 & MAC2 must verify after zeroing bytes [1..4] (Cloudflare WARP wire behavior)
        let mut zeroed = init.clone();
        zeroed[1..4].fill(0);
        let srv_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &srv_pub);
        let expected_mac1 = blake2s128_mac(&srv_mac1_key, &zeroed[..116]);
        assert_eq!(&init[116..132], &expected_mac1);
        let expected_mac2 = blake2s128_mac(&cookie, &zeroed[..132]);
        assert_eq!(&init[132..148], &expected_mac2);
        // Must NOT equal MAC over non-zero reserved bytes
        let wrong_mac1 = blake2s128_mac(&srv_mac1_key, &init[..116]);
        assert_ne!(&init[116..132], &wrong_mac1);

        // Now synthesize a valid server response carrying non-zero WARP reserved bytes [2, 0xAA, 0xBB, 0xCC]
        // whose MAC1 was computed over standard [2, 0, 0, 0]
        let cli_idx = u32::from_le_bytes(init[4..8].try_into().unwrap());
        let mut cli_ephem = [0u8; 32];
        cli_ephem.copy_from_slice(&init[8..40]);

        let (mut ck, mut h) = initial_noise_state();
        h = blake2s256_pair(&h, &srv_pub);
        h = blake2s256_pair(&h, &cli_ephem);
        ck = kdf1(&ck, &cli_ephem);
        let ss_es = x25519_shared(&srv_priv, &cli_ephem).unwrap();
        let (ck_next, k1) = kdf2(&ck, &ss_es);
        ck = ck_next;
        let mut static_plain = [0u8; 32];
        static_plain.copy_from_slice(&init[40..72]);
        let tag1 = &init[72..88];
        ChaCha20Poly1305::new((&k1).into())
            .decrypt_in_place_detached((&[0u8; 12]).into(), &h, &mut static_plain, tag1.into())
            .unwrap();
        assert_eq!(static_plain, cli_pub);
        h = blake2s256_pair(&h, &init[40..88]);
        let ss_ss = x25519_shared(&srv_priv, &cli_pub).unwrap();
        let (ck_next, _k2) = kdf2(&ck, &ss_ss);
        ck = ck_next;
        h = blake2s256_pair(&h, &init[88..116]);

        let (srv_e_priv_b64, srv_e_pub_b64) = awgm_crypto::generate_wg_keypair();
        let srv_e_priv = decode_wg_key(&srv_e_priv_b64).unwrap();
        let srv_e_pub = decode_wg_key(&srv_e_pub_b64).unwrap();
        h = blake2s256_pair(&h, &srv_e_pub);
        ck = kdf1(&ck, &srv_e_pub);
        ck = kdf1(&ck, &x25519_shared(&srv_e_priv, &cli_ephem).unwrap());
        ck = kdf1(&ck, &x25519_shared(&srv_e_priv, &cli_pub).unwrap());
        let (_ck_final, tau, key) = kdf3(&ck, &[0u8; 32]);
        h = blake2s256_pair(&h, &tau);
        let empty_tag = ChaCha20Poly1305::new((&key).into())
            .encrypt_in_place_detached((&[0u8; 12]).into(), &h, &mut [])
            .unwrap();

        let mut resp = [0u8; MSG_RESPONSE_SIZE];
        resp[0..4].copy_from_slice(&MSG_RESPONSE_TYPE.to_le_bytes());
        resp[4..8].copy_from_slice(&77u32.to_le_bytes());
        resp[8..12].copy_from_slice(&cli_idx.to_le_bytes());
        resp[12..44].copy_from_slice(&srv_e_pub);
        resp[44..60].copy_from_slice(empty_tag.as_slice());
        let cli_mac1_key = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);
        let resp_mac1 = blake2s128_mac(&cli_mac1_key, &resp[..60]);
        resp[60..76].copy_from_slice(&resp_mac1);
        // Overlay WARP reserved bytes AFTER MAC1
        resp[1..4].copy_from_slice(&reserved);

        assert!(
            peer.consume_handshake_response(&cli_priv, &cli_mac1_key, &resp, &obf),
            "WARP response with non-zero reserved bytes after MAC1 must be accepted"
        );
        assert!(peer.current.is_some());
    }

    #[tokio::test]
    async fn multi_peer_cryptokey_routing_rejects_spoofed_more_specific_source_ip() {
        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, peer_a_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (_, peer_b_pub_b64) = awgm_crypto::generate_wg_keypair();
        let cli_priv = decode_wg_key(&cli_priv_b64).unwrap();
        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let peer_a_pub = decode_wg_key(&peer_a_pub_b64).unwrap();
        let peer_b_pub = decode_wg_key(&peer_b_pub_b64).unwrap();
        let obf = AwgObfConfig::default();

        // Peer A has 0.0.0.0/0, Peer B owns the more-specific 10.50.0.0/24 subnet.
        let mut peer_a = PeerState::new(
            &cli_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip("127.0.0.1:51821".parse().unwrap()),
                public_key: peer_a_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();
        let mut peer_b = PeerState::new(
            &cli_priv,
            PeerConfig {
                endpoint_target: TargetAddr::Ip("127.0.0.1:51822".parse().unwrap()),
                public_key: peer_b_pub,
                preshared_key: [0u8; 32],
                allowed_ips: vec!["10.50.0.0/24".parse().unwrap()],
                persistent_keepalive: UintRangeField::single(0),
                reserved: None,
            },
            &obf,
        )
        .unwrap();

        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let idx_a = 0x1001u32;
        let idx_b = 0x2002u32;
        peer_a.current = Some(Arc::new(SessionKeypair {
            local_index: idx_a,
            remote_index: 1,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key_a),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key_a),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));
        peer_b.current = Some(Arc::new(SessionKeypair {
            local_index: idx_b,
            remote_index: 2,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key_b),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key_b),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        }));

        let seal_transport = |local_idx: u32, key: &[u8; 32], nonce_val: u64, ip: &[u8]| {
            let mut wire = vec![0u8; MSG_TRANSPORT_HEADER_SIZE + ip.len() + AEAD_TAG_SIZE];
            wire[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
            wire[4..8].copy_from_slice(&local_idx.to_le_bytes());
            wire[8..16].copy_from_slice(&nonce_val.to_le_bytes());
            wire[16..16 + ip.len()].copy_from_slice(ip);
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
            let tag = ChaCha20Poly1305::new(key.into())
                .encrypt_in_place_detached((&nonce).into(), &[], &mut wire[16..16 + ip.len()])
                .unwrap();
            wire[16 + ip.len()..].copy_from_slice(tag.as_slice());
            wire
        };

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let (tx_stack, mut rx_stack) = mpsc::channel(4);
        let disp = L3Dispatcher::standalone(tx_stack);
        let mut peers = vec![peer_a, peer_b];
        let mut clock = Tai64nClock::new();
        let cps_ctr = AtomicU32::new(0);
        let mut dns_tasks = tokio::task::JoinSet::new();
        let mut hs_tasks = tokio::task::JoinSet::new();
        let local_mac1 = blake2s256_pair(WG_LABEL_MAC1, &cli_pub);

        // 1. Peer A (0.0.0.0/0) spoofs source IP 10.50.0.1 owned by Peer B -> MUST BE DROPPED
        let spoofed_ip = crate::ip_stack::build_ipv4_udp_packet(
            Ipv4Addr::new(10, 50, 0, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            b"spoof",
            1,
        )
        .unwrap();
        let mut wire_spoof = seal_transport(idx_a, &key_a, 1, &spoofed_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_spoof,
            "127.0.0.1:51821".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert!(
            rx_stack.try_recv().is_err(),
            "Peer A (0.0.0.0/0) must not inject packets with source IP owned by Peer B (10.50.0.0/24)"
        );

        // 2. Peer B legitimately sends source IP 10.50.0.1 -> MUST BE DELIVERED
        let mut wire_legit_b = seal_transport(idx_b, &key_b, 1, &spoofed_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_legit_b,
            "127.0.0.1:51822".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert_eq!(rx_stack.try_recv().unwrap(), spoofed_ip);

        // 3. Peer A legitimately sends source IP 1.1.1.1 -> MUST BE DELIVERED
        let legit_a_ip = crate::ip_stack::build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            12345,
            b"ok-a",
            2,
        )
        .unwrap();
        let mut wire_legit_a = seal_transport(idx_a, &key_a, 2, &legit_a_ip);
        process_incoming_udp_packet(
            "test",
            &udp,
            &mut wire_legit_a,
            "127.0.0.1:51821".parse().unwrap(),
            &cli_priv,
            &cli_pub,
            &local_mac1,
            1408,
            &obf,
            false,
            &DialOptions::default(),
            &mut peers,
            &mut clock,
            &cps_ctr,
            &disp,
            &mut dns_tasks,
            &mut hs_tasks,
        )
        .await;
        assert_eq!(rx_stack.try_recv().unwrap(), legit_a_ip);
    }

    #[test]
    fn wireguard_swap_endpoint_updates_peer_and_rejects_degenerate_key() {
        let (priv_k, _) = awgm_crypto::generate_wg_keypair();
        let (_, peer1_pub) = awgm_crypto::generate_wg_keypair();
        let (_, peer2_pub) = awgm_crypto::generate_wg_keypair();
        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "awg",
                "tag": "warp-awg",
                "address": ["172.16.0.2/32"],
                "private_key": priv_k,
                "peers": [{
                    "address": "162.159.192.1",
                    "port": 2408,
                    "public_key": peer1_pub,
                    "allowed_ips": ["0.0.0.0/0"]
                }]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob =
            WireGuardOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        // Reject port 0, control chars in host, and all-zero (low-order) public key without mutating state
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.193.2".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "evil\nfake:443".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "bad host:51820".into(),
                ..Default::default()
            })
            .is_err()
        );
        for bad_bracket in ["]:443", "]]:51820", "foo[bar]:443", "example.com]:443"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: bad_bracket.into(),
                    ..Default::default()
                })
                .is_err(),
                "expected malformed bracketed endpoint '{bad_bracket}' to be rejected"
            );
        }
        let zero_key =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 32]);
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.193.2:500".into(),
                peer_public_key: Some(zero_key),
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(ob.swap_epoch.load(Ordering::Acquire), 0);

        // Valid swap updates endpoint, peer public key, reserved bytes, and bumps swap_epoch
        let res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: "188.114.96.5:4500".into(),
                peer_public_key: Some(peer2_pub.clone()),
                reserved: Some([7, 8, 9]),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.tag, "warp-awg");
        assert_eq!(res.kind, "AmneziaWG");
        assert_eq!(res.endpoint, "188.114.96.5:4500");
        assert_eq!(ob.swap_epoch.load(Ordering::Acquire), 1);

        let peers = ob.peers.read().unwrap();
        assert_eq!(peers[0].endpoint_target.to_string(), "188.114.96.5:4500");
        assert_eq!(peers[0].public_key, decode_wg_key(&peer2_pub).unwrap());
        assert_eq!(peers[0].reserved, Some([7, 8, 9]));
    }

    #[tokio::test]
    async fn wireguard_live_swap_endpoint_switches_peer_without_dropping_stack() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_a_priv_b64, srv_a_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_b_priv_b64, srv_b_pub_b64) = awgm_crypto::generate_wg_keypair();
        let psk_a = [0x11u8; 32];
        let psk_b = [0x22u8; 32];
        let psk_a_b64 = base64::engine::general_purpose::STANDARD.encode(psk_a);
        let psk_b_b64 = base64::engine::general_purpose::STANDARD.encode(psk_b);

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "wireguard",
                "tag": "wg-live-swap",
                "address": ["10.98.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_a_pub_b64}",
                    "preshared_key": "{psk_a_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            addr_a.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob =
            WireGuardOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        let spawn_mock_peer = |sock: UdpSocket,
                               srv_priv: [u8; 32],
                               srv_pub: [u8; 32],
                               cli_pub: [u8; 32],
                               psk: [u8; 32],
                               expected_ping: &'static [u8],
                               reply_pong: &'static [u8]| {
            tokio::spawn(async move {
                let mock = MockAwg31Server {
                    server_priv: srv_priv,
                    server_pub: srv_pub,
                    client_pub: cli_pub,
                    psk,
                    obf: AwgObfConfig::default(),
                };
                let mut buf = vec![0u8; 4096];
                let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
                loop {
                    let (n, peer_addr) = sock.recv_from(&mut buf).await.unwrap();
                    if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                        mock.handle_initiation(&mut buf[..n])
                    {
                        sock.send_to(&resp_wire, peer_addr).await.unwrap();
                        session = Some((send_c, recv_c, cli_idx, 0));
                        continue;
                    }
                    let Some((send_c, recv_c, cli_idx, tx_ctr)) = session.as_mut() else {
                        continue;
                    };
                    if n < 32 {
                        continue;
                    }
                    let ctr = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                    let mut nonce = [0u8; 12];
                    nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                    let mut plain = buf[16..n - 16].to_vec();
                    let tag = chacha20poly1305::Tag::from_slice(&buf[n - 16..n]);
                    if recv_c
                        .decrypt_in_place_detached((&nonce).into(), &[], &mut plain, tag)
                        .is_err()
                    {
                        continue;
                    }
                    if plain.len() < 28 || (plain[0] >> 4) != 4 || plain[9] != 17 {
                        continue;
                    }
                    let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                    let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                    let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                    let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                    let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                    if &plain[28..20 + udp_len] != expected_ping {
                        continue;
                    }
                    let reply_ip =
                        build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, reply_pong, 1)
                            .unwrap();
                    let mut wire = vec![0u8; 16 + reply_ip.len() + 16];
                    wire[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
                    wire[4..8].copy_from_slice(&cli_idx.to_le_bytes());
                    wire[8..16].copy_from_slice(&tx_ctr.to_le_bytes());
                    wire[16..16 + reply_ip.len()].copy_from_slice(&reply_ip);
                    let mut tx_nonce = [0u8; 12];
                    tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                    *tx_ctr += 1;
                    let end = 16 + reply_ip.len();
                    let t = send_c
                        .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[16..end])
                        .unwrap();
                    wire[end..end + 16].copy_from_slice(t.as_slice());
                    sock.send_to(&wire, peer_addr).await.unwrap();
                    break;
                }
            })
        };

        let task_a = spawn_mock_peer(
            sock_a,
            decode_wg_key(&srv_a_priv_b64).unwrap(),
            decode_wg_key(&srv_a_pub_b64).unwrap(),
            decode_wg_key(&cli_pub_b64).unwrap(),
            psk_a,
            b"PING-A",
            b"PONG-A",
        );
        let task_b = spawn_mock_peer(
            sock_b,
            decode_wg_key(&srv_b_priv_b64).unwrap(),
            decode_wg_key(&srv_b_pub_b64).unwrap(),
            decode_wg_key(&cli_pub_b64).unwrap(),
            psk_b,
            b"PING-B",
            b"PONG-B",
        );

        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-A", &target).await.unwrap();
        let mut resp = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("peer A echo timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-A");
        task_a.await.unwrap();

        // Live hot-swap to Peer B (new endpoint, new peer key, new PSK) without re-dialing `udp`!
        let swap_res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: addr_b.to_string(),
                peer_public_key: Some(srv_b_pub_b64),
                preshared_key: Some(psk_b_b64.into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(swap_res.endpoint, addr_b.to_string());

        // Give run_wg_control a brief moment to complete proactive handshake with Peer B,
        // then send over the SAME existing VirtualIpStack UDP socket.
        tokio::time::sleep(Duration::from_millis(80)).await;
        udp.send_to(b"PING-B", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut resp))
            .await
            .expect("peer B echo after live swap timed out")
            .unwrap();
        assert_eq!(&resp[..n], b"PONG-B");
        task_b.await.unwrap();
    }

    #[test]
    fn fast_csprng_produces_unique_nonces_and_respects_ranges() {
        let mut rng = FastCsprng::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..512 {
            let mut nonce = [0u8; 12];
            rng.fill_bytes(&mut nonce);
            assert!(seen.insert(nonce), "duplicate 12-byte HPK nonce generated");
        }
        // Force an immediate refill at the rekey boundary and verify rekey executes.
        rng.pos = CSPRNG_BUF_LEN;
        rng.refills = CSPRNG_REKEY_REFILLS;
        let mut after_rekey = [0u8; 64];
        rng.fill_bytes(&mut after_rekey);
        assert_eq!(rng.refills, 1);
        assert!(after_rekey.iter().any(|&b| b != 0));

        let r = UintRangeField::range(100, 110);
        for _ in 0..100 {
            let v = rng.pick_range(r);
            assert!((100..=110).contains(&v));
        }
        assert_eq!(rng.rand_below(0), 0);
        assert_eq!(rng.rand_below(1), 0);
        for _ in 0..50 {
            assert!(rng.rand_below(17) < 17);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sockaddr_storage_roundtrip_v4_and_v6() {
        let v4: SocketAddr = "203.0.113.10:51831".parse().unwrap();
        let (st4, len4) = socket_addr_to_storage(v4);
        assert_eq!(storage_to_socket_addr(&st4, len4), Some(v4));

        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:db8::cafe".parse().unwrap(),
            51830,
            0x0001_2345,
            7,
        ));
        let (st6, len6) = socket_addr_to_storage(v6);
        let raw_sa6 = unsafe {
            std::ptr::read_unaligned(
                (&st6 as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
            )
        };
        assert_eq!(raw_sa6.sin6_flowinfo, 0x0001_2345u32.to_be());
        assert_eq!(storage_to_socket_addr(&st6, len6), Some(v6));
    }

    #[tokio::test]
    async fn rekey_notified_resets_when_ctrl_channel_full() {
        let key = [0x42u8; 32];
        let kp = Arc::new(SessionKeypair {
            local_index: 7,
            remote_index: 9,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now() - Duration::from_secs(125),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        let peer_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let udp = UdpPair {
            v4: Some(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap())),
            v6: None,
        };
        let snap = DataPlaneSnapshot {
            udp,
            has_reserved: false,
            any_pending_hs: false,
            peers: vec![PeerFastEntry {
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                reserved: None,
                active_addr: Some(peer_addr),
                roam_notified: AtomicBool::new(false),
                current: Some(Arc::clone(&kp)),
                previous: None,
                activity: Arc::new(PeerActivity::new()),
            }],
        };
        let obf = AwgObfConfig::default();
        let (stack_tx, _stack_rx) = mpsc::channel(4);
        let (tun_tx, _tun_rx) = mpsc::channel(4);
        let l3_hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 99, 0, 2), 32)),
                local_v6: None,
                mtu: 1420,
            },
            tun_tx,
        );
        let disp = L3Dispatcher::new(stack_tx, l3_hub);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(1);
        // Saturate ctrl_tx so try_send returns TrySendError::Full.
        ctrl_tx.try_send(CtrlEvent::NeedRekey(99)).unwrap();

        let make_keepalive = |ctr: u64| {
            let mut pkt = vec![0u8; MSG_TRANSPORT_MIN_SIZE];
            pkt[0..4].copy_from_slice(&MSG_TRANSPORT_TYPE.to_le_bytes());
            pkt[4..8].copy_from_slice(&7u32.to_le_bytes());
            pkt[8..16].copy_from_slice(&ctr.to_le_bytes());
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
            let tag = AeadCipher::new_chacha20_poly1305(&key)
                .seal_in_place_detached(&nonce, &[], &mut [])
                .unwrap();
            pkt[16..32].copy_from_slice(&tag);
            pkt
        };

        // Idle aged keypair without data activity must NOT trigger tick-driven rekey.
        assert!(!kp.rekey_needed.load(Ordering::Relaxed));

        let mut pkt0 = make_keepalive(0);
        handle_rx_datagram(&mut pkt0, peer_addr, &snap, &obf, &disp, &ctrl_tx);
        // Must NOT stay permanently latched after ctrl_tx overflow, while rekey_needed
        // stays armed so the 500ms control tick still fires rekey even if traffic pauses.
        assert!(!kp.rekey_notified.load(Ordering::Relaxed));
        assert!(kp.rekey_needed.load(Ordering::Relaxed));

        // Drain saturation item, then feed next packet -> NeedRekey(0) must now be delivered.
        assert!(matches!(ctrl_rx.try_recv(), Ok(CtrlEvent::NeedRekey(99))));
        let mut pkt1 = make_keepalive(1);
        handle_rx_datagram(&mut pkt1, peer_addr, &snap, &obf, &disp, &ctrl_tx);
        assert!(kp.rekey_notified.load(Ordering::Relaxed));
        assert!(matches!(ctrl_rx.try_recv(), Ok(CtrlEvent::NeedRekey(0))));
    }

    #[tokio::test]
    async fn awg31_batched_l3_burst_and_network_rebind() {
        use base64::Engine;

        let (cli_priv_b64, cli_pub_b64) = awgm_crypto::generate_wg_keypair();
        let (srv_priv_b64, srv_pub_b64) = awgm_crypto::generate_wg_keypair();
        let hpk_raw = [0x5Au8; 32];
        let hpk_b64 = base64::engine::general_purpose::STANDARD.encode(hpk_raw);

        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();

        let cfg_json = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg",
                "tag": "awg31-burst",
                "address": ["10.99.0.2/32"],
                "private_key": "{cli_priv_b64}",
                "mtu": 1408,
                "s1": 14,
                "s2": 16,
                "s3": 14,
                "s4": 24,
                "h1": "1000-2000",
                "h2": "3000-4000",
                "h3": "5000-6000",
                "h4": "7000-8000",
                "header_protection_key": "{hpk_b64}",
                "content_padding_addition": "8-32",
                "random_trailers": true,
                "peers": [{{
                    "address": "127.0.0.1",
                    "port": {},
                    "public_key": "{srv_pub_b64}",
                    "allowed_ips": ["0.0.0.0/0"]
                }}]
            }}]
        }}"#,
            srv_addr.port()
        );
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ep = &cfg.endpoints[0];
        let mock_obf = AwgObfConfig::from_endpoint(ep).unwrap();

        let cli_pub = decode_wg_key(&cli_pub_b64).unwrap();
        let srv_priv = decode_wg_key(&srv_priv_b64).unwrap();
        let srv_pub = decode_wg_key(&srv_pub_b64).unwrap();

        let srv_task = tokio::spawn(async move {
            let mock = MockAwg31Server {
                server_priv: srv_priv,
                server_pub: srv_pub,
                client_pub: cli_pub,
                psk: [0u8; 32],
                obf: mock_obf,
            };
            let mut buf = vec![0u8; 4096];
            let mut session: Option<(ChaCha20Poly1305, ChaCha20Poly1305, u32, u64)> = None;
            let mut echoed = 0usize;
            let target_echoes = 64 + 16;
            while echoed < target_echoes {
                let (n, peer_addr) = srv_sock.recv_from(&mut buf).await.unwrap();
                if let Some((resp_wire, send_c, recv_c, cli_idx)) =
                    mock.handle_initiation(&mut buf[..n])
                {
                    srv_sock.send_to(&resp_wire, peer_addr).await.unwrap();
                    session = Some((send_c, recv_c, cli_idx, 0));
                    continue;
                }
                let Some((send_c, recv_c, cli_idx, tx_ctr)) = session.as_mut() else {
                    continue;
                };
                if n < mock.obf.s4 + MSG_TRANSPORT_MIN_SIZE {
                    continue;
                }
                let mut hdr_mask = [0u8; MSG_TRANSPORT_HEADER_SIZE];
                if let Some(mut c) = mock.obf.init_header_cipher(&buf[..n]) {
                    c.apply_keystream(&mut hdr_mask);
                }
                let h = mock.obf.s4;
                for i in 0..MSG_TRANSPORT_HEADER_SIZE {
                    buf[h + i] ^= hdr_mask[i];
                }
                let wire_type = u32::from_le_bytes(buf[h..h + 4].try_into().unwrap());
                if !mock.obf.h4.contains(wire_type) {
                    continue;
                }
                let ctr = u64::from_le_bytes(buf[h + 8..h + 16].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&ctr.to_le_bytes());
                let mut plain = buf[h + 16..n - 16].to_vec();
                let tag = chacha20poly1305::Tag::from_slice(&buf[n - 16..n]);
                if recv_c
                    .decrypt_in_place_detached((&nonce).into(), &[], &mut plain, tag)
                    .is_err()
                {
                    continue;
                }
                if plain.len() < 28 || (plain[0] >> 4) != 4 || plain[9] != 17 {
                    continue;
                }
                let src_ip = Ipv4Addr::new(plain[12], plain[13], plain[14], plain[15]);
                let dst_ip = Ipv4Addr::new(plain[16], plain[17], plain[18], plain[19]);
                let src_port = u16::from_be_bytes([plain[20], plain[21]]);
                let dst_port = u16::from_be_bytes([plain[22], plain[23]]);
                let udp_len = u16::from_be_bytes([plain[24], plain[25]]) as usize;
                let payload = &plain[28..20 + udp_len];

                let reply_ip =
                    build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, payload, 1).unwrap();
                let mut wire = vec![0u8; mock.obf.s4 + 16 + reply_ip.len() + 16];
                random_bytes(&mut wire[..mock.obf.s4]).unwrap();
                wire[h..h + 4].copy_from_slice(&pick_range(mock.obf.h4).to_le_bytes());
                wire[h + 4..h + 8].copy_from_slice(&cli_idx.to_le_bytes());
                wire[h + 8..h + 16].copy_from_slice(&tx_ctr.to_le_bytes());
                wire[h + 16..h + 16 + reply_ip.len()].copy_from_slice(&reply_ip);
                let mut tx_nonce = [0u8; 12];
                tx_nonce[4..12].copy_from_slice(&tx_ctr.to_le_bytes());
                *tx_ctr += 1;
                let end = h + 16 + reply_ip.len();
                let t = send_c
                    .encrypt_in_place_detached((&tx_nonce).into(), &[], &mut wire[h + 16..end])
                    .unwrap();
                wire[end..end + 16].copy_from_slice(t.as_slice());
                if let Some(mut c) = mock.obf.init_header_cipher(&wire) {
                    c.apply_keystream(&mut wire[h..h + 16]);
                }
                srv_sock.send_to(&wire, peer_addr).await.unwrap();
                echoed += 1;
            }
        });

        let ob = WireGuardOutbound::from_endpoint(ep, DialOptions::default()).unwrap();
        let mut l3 = ob.open_l3().await.unwrap();
        let nat_port = l3.info.nat_port_min;
        let local_v4 = l3.info.local_v4.unwrap();

        // Warm up handshake with packet 0, then blast 63 more packets (> WG_BATCH_SIZE=32)
        let pkt0 = build_ipv4_udp_packet(
            local_v4,
            nat_port,
            Ipv4Addr::new(1, 1, 1, 1),
            5353,
            &0u32.to_be_bytes(),
            1,
        )
        .unwrap();
        l3.tx.send(pkt0).await.unwrap();
        let r0 = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
            .await
            .expect("initial AWG 3.1 L3 echo timed out")
            .unwrap();
        assert_eq!(&r0[28..32], &0u32.to_be_bytes());

        for seq in 1u32..64 {
            let p = build_ipv4_udp_packet(
                local_v4,
                nat_port,
                Ipv4Addr::new(1, 1, 1, 1),
                5353,
                &seq.to_be_bytes(),
                1,
            )
            .unwrap();
            l3.tx.send(p).await.unwrap();
        }
        let mut received = std::collections::HashSet::new();
        for _ in 1..64 {
            let r = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
                .await
                .expect("batched AWG 3.1 L3 echo timed out")
                .unwrap();
            let seq = u32::from_be_bytes(r[28..32].try_into().unwrap());
            received.insert(seq);
        }
        assert_eq!(received.len(), 63);

        // Trigger WAN flap / UDP socket rebind and confirm RX worker switches immediately to new socket.
        ob.on_network_change();
        tokio::time::sleep(Duration::from_millis(80)).await;
        for seq in 100u32..116 {
            let p = build_ipv4_udp_packet(
                local_v4,
                nat_port,
                Ipv4Addr::new(1, 1, 1, 1),
                5353,
                &seq.to_be_bytes(),
                1,
            )
            .unwrap();
            l3.tx.send(p).await.unwrap();
        }
        let mut after_rebind = std::collections::HashSet::new();
        for _ in 0..16 {
            let r = tokio::time::timeout(Duration::from_secs(5), l3.rx.recv())
                .await
                .expect("post-rebind AWG 3.1 L3 echo timed out")
                .unwrap();
            let seq = u32::from_be_bytes(r[28..32].try_into().unwrap());
            after_rebind.insert(seq);
        }
        assert_eq!(after_rebind.len(), 16);
        srv_task.await.unwrap();
    }

    #[test]
    fn wg_crypto_pool_preserves_chunk_order_and_handles_replays() {
        let pool = WgCryptoPool::global();
        let chunks: Vec<Vec<u32>> = (0..4).map(|c| (c * 16..(c + 1) * 16).collect()).collect();
        let out = pool.execute_chunks(chunks, |ch| ch.into_iter().map(|x| x * 3 + 1).collect());
        let flat: Vec<u32> = out.into_iter().flatten().collect();
        let expected: Vec<u32> = (0u32..64).map(|x| x * 3 + 1).collect();
        assert_eq!(flat, expected);
    }

    #[tokio::test]
    async fn wg_crypto_pool_parallel_awg31_tx_rx_and_replay_rejection() {
        let obf = Arc::new(AwgObfConfig {
            s4: 16,
            h4: UintRangeField::range(5000, 5099),
            header_protection_key: Some([0x5a; 32]),
            ..AwgObfConfig::default()
        });
        let key = [0x33u8; 32];
        let kp = Arc::new(SessionKeypair {
            local_index: 0x1122_3344,
            remote_index: 0x1122_3344,
            send_cipher: AeadCipher::new_chacha20_poly1305(&key),
            recv_cipher: AeadCipher::new_chacha20_poly1305(&key),
            send_nonce: PortableAtomicU64::new(0),
            replay: StdMutex::new(ReplayFilter::new()),
            created: Instant::now(),
            rekey_after: Duration::from_secs(120),
            reject_after: Duration::from_secs(180),
            rekey_triggered: AtomicBool::new(false),
            rekey_notified: AtomicBool::new(false),
            rekey_needed: AtomicBool::new(false),
        });
        let peer_addr: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let src_ip = Ipv4Addr::new(10, 66, 0, 2);
        let dst_ip = Ipv4Addr::new(10, 66, 0, 1);

        let mut tx_jobs = Vec::with_capacity(24);
        for seq in 0u32..24 {
            let pkt =
                build_ipv4_udp_packet(src_ip, 40000, dst_ip, 50000, &seq.to_be_bytes(), 1).unwrap();
            let nonce_val = kp.next_send_nonce().unwrap();
            tx_jobs.push(TxCryptoJob {
                kp: Arc::clone(&kp),
                plaintext: pkt,
                wire: Vec::with_capacity(256),
                nonce_val,
                msg_type: 5000 + (seq % 100),
                pad_len: 16,
                addr: peer_addr,
            });
        }

        let pool = WgCryptoPool::global();
        let tx_chunks: Vec<Vec<TxCryptoJob>> = tx_jobs.into_iter().enumerate().fold(
            vec![Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            |mut acc, (i, j)| {
                acc[i / 6].push(j);
                acc
            },
        );
        let obf_tx = Arc::clone(&obf);
        let encrypted: Vec<TxCryptoDone> = pool
            .execute_chunks(tx_chunks, move |ch| crypto_encrypt_tx_chunk(ch, &obf_tx))
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(encrypted.len(), 24);
        assert!(encrypted.iter().all(|e| e.ok));

        // Build RX jobs: 24 valid + 4 duplicate replays + 1 corrupted AEAD tag.
        let mut rx_jobs = Vec::with_capacity(29);
        for (slot, item) in encrypted.iter().enumerate() {
            rx_jobs.push(RxCryptoJob {
                slot,
                buf: item.wire.clone(),
                len: item.wire.len(),
                src_addr: peer_addr,
            });
        }
        for dup in 0..4 {
            rx_jobs.push(RxCryptoJob {
                slot: 24 + dup,
                buf: encrypted[dup * 5].wire.clone(),
                len: encrypted[dup * 5].wire.len(),
                src_addr: peer_addr,
            });
        }
        let mut bad = encrypted[3].wire.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        rx_jobs.push(RxCryptoJob {
            slot: 28,
            buf: bad,
            len: encrypted[3].wire.len(),
            src_addr: peer_addr,
        });

        let udp = UdpPair::bind(&DialOptions::default()).unwrap();
        let snap = Arc::new(DataPlaneSnapshot {
            udp,
            has_reserved: false,
            any_pending_hs: false,
            peers: vec![PeerFastEntry {
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                reserved: None,
                active_addr: Some(peer_addr),
                roam_notified: AtomicBool::new(false),
                current: Some(Arc::clone(&kp)),
                previous: None,
                activity: Arc::new(PeerActivity::new()),
            }],
        });

        let mut rx_chunks = vec![Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for (i, job) in rx_jobs.into_iter().enumerate() {
            rx_chunks[(i / 8).min(3)].push(job);
        }
        let snap_rx = Arc::clone(&snap);
        let obf_rx = Arc::clone(&obf);
        let done_chunks = pool.execute_chunks(rx_chunks, move |ch| {
            crypto_decrypt_rx_chunk(ch, &snap_rx, &obf_rx)
        });

        let (stack_tx, mut stack_rx) = mpsc::channel::<Vec<u8>>(64);
        let (tx_to_tunnel, _rx_from_hub) = mpsc::channel::<Vec<u8>>(64);
        let hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((dst_ip, 32)),
                local_v6: None,
                mtu: 1280,
            },
            tx_to_tunnel,
        );
        let disp = L3Dispatcher::new(stack_tx, hub);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);

        for chunk in done_chunks {
            for item in chunk {
                if let Some(meta) = item.decrypted {
                    finalize_decrypted_rx(
                        meta,
                        &item.buf,
                        item.src_addr,
                        &snap,
                        obf.s4,
                        &disp,
                        &ctrl_tx,
                    );
                }
            }
        }

        let mut got_seqs = Vec::new();
        while let Ok(pkt) = stack_rx.try_recv() {
            got_seqs.push(u32::from_be_bytes(pkt[28..32].try_into().unwrap()));
        }
        let expected_seqs: Vec<u32> = (0u32..24).collect();
        assert_eq!(got_seqs, expected_seqs);
    }

    #[test]
    fn cps_chain_parse_rejects_oversized_tags_and_waits() {
        assert!(CpsChain::parse("<r 200000000>").is_err());
        assert!(CpsChain::parse("<rc 5000>").is_err());
        assert!(CpsChain::parse("<rd 5000>").is_err());
        assert!(CpsChain::parse("<dz 5000>").is_err());
        assert!(CpsChain::parse("<wt 30001>").is_err());
        assert!(CpsChain::parse("<wt 20000><wt 20000>").is_err());
        let wt0_bomb = "<r 4096><wt 0>".repeat(80);
        assert!(CpsChain::parse(&wt0_bomb).is_err());
        assert!(CpsChain::parse("<r 64><wt 500><b 0xdeadbeef>").is_ok());
    }
}
