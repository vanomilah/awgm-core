use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use awgm_crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, tls13_record_nonce};
use awgm_crypto::vision::VisionState;
use awgm_proto::{Outbound, ProxyStream, TargetAddr};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Encapsulate;
use ml_kem::{Encoded, EncodedSizeUser, MlKem768Params};
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::acl::DestinationAcl;
use crate::guard::{ClientLease, ClientSpec, ConnKind, ServerClientGuard, normalize_client_id};
use crate::util::{
    IdleTracker, SecretKey32, TargetResolveOptions, cancel_or_timeout, link_cancellation,
    wait_idle_expired,
};
use crate::vless::{
    VLESS_ADDR_DOMAIN, VLESS_ADDR_IPV4, VLESS_ADDR_IPV6, VLESS_CMD_MUX, VLESS_CMD_TCP,
    VLESS_CMD_UDP, VlessClientSpec, VlessParseError, dial_tcp_targets, dial_udp_targets,
    parse_vless_header_ex, resolve_and_check_targets_with_options,
};

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

const TLS_REC_CCS: u8 = 0x14;
const TLS_REC_ALERT: u8 = 0x15;
const TLS_REC_HANDSHAKE: u8 = 0x16;
const TLS_REC_APPDATA: u8 = 0x17;
const TLS_MAX_PLAINTEXT: usize = 16_384;
const TLS_MAX_CIPHERTEXT: usize = TLS_MAX_PLAINTEXT + 256;
const TLS_MAX_WIRE_RECORD: usize = 5 + TLS_MAX_PLAINTEXT + 1 + AEAD_TAG_LEN;
const MAX_CLIENT_HELLO_BYTES: usize = 16_384;
const MAX_S2C_DEST_BYTES: usize = 17 * 1024;
const MAX_USELESS_RECORDS: usize = 32;
const MAX_KEY_UPDATES: usize = 8;
const MAX_CONCURRENT_CONNS_CAP: usize = 65_535;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const DEFAULT_MAX_CONCURRENT_CONNS: usize = 512;
const MAX_PREAUTH_HANDSHAKES: usize = 128;
const MAX_CONCURRENT_FALLBACKS: usize = 64;
const DEST_DIAL_TIMEOUT: Duration = Duration::from_secs(8);
const DEST_FLIGHT_QUIESCENCE: Duration = Duration::from_millis(150);
const DEST_FLIGHT_SINGLE_SMALL_QUIESCENCE: Duration = Duration::from_millis(250);
const MAX_NST_MIMIC_LEN: usize = 512;
const REALITY_REPLAY_CACHE_CAP: usize = 4096;
const REALITY_REPLAY_MIN_TTL_SECS: u64 = 300;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_HALF_CLOSE_GRACE: Duration = Duration::from_secs(2);
const FALLBACK_MAX_DURATION: Duration = Duration::from_secs(60);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

const MUX_STATUS_NEW: u8 = 0x01;
const MUX_STATUS_KEEP: u8 = 0x02;
const MUX_STATUS_END: u8 = 0x03;
const MUX_STATUS_KEEPALIVE: u8 = 0x04;
const MUX_OPT_DATA: u8 = 0x01;
const MUX_OPT_ERROR: u8 = 0x02;
const MUX_NET_TCP: u8 = 0x01;
const MUX_NET_UDP: u8 = 0x02;
const MUX_MAX_SUBS: usize = 32;
#[cfg(target_pointer_width = "32")]
const MUX_MAX_UDP_SUBS: usize = 8;
#[cfg(not(target_pointer_width = "32"))]
const MUX_MAX_UDP_SUBS: usize = 16;
#[cfg(target_pointer_width = "32")]
const MUX_MAX_UPLINK_QUEUED_BYTES: usize = 512 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const MUX_MAX_UPLINK_QUEUED_BYTES: usize = 1024 * 1024;
#[cfg(target_pointer_width = "32")]
const MUX_MAX_DOWNLINK_QUEUED_BYTES: usize = 512 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const MUX_MAX_DOWNLINK_QUEUED_BYTES: usize = 1024 * 1024;
const MUX_SUB_CHAN_CAP: usize = 16;
const MUX_DOWN_CHAN_CAP: usize = 32;
const MUX_LOCAL_CTRL_CAP: usize = 128;
const MUX_MAX_SNIFF_BYTES: usize = 4096;
const MUX_META_MAX: usize = 1024;
const MUX_DOWN_BUF: usize = 8192;
const MAX_UDP_ACC_BYTES: usize = 128 * 1024;
const MAX_CONSECUTIVE_EMPTY_UDP_FRAMES: usize = 16;

/// Decode a REALITY `short_id` hex string (0..=16 even hex chars) into an 8-byte left-aligned,
/// right-zero-padded array matching `github.com/xtls/reality`.
pub fn parse_reality_short_id(raw: &str) -> Result<[u8; 8]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok([0u8; 8]);
    }
    if trimmed.len() > 16 || !trimmed.len().is_multiple_of(2) {
        bail!("short_id must be even hex up to 16 chars, got '{trimmed}'");
    }
    let decoded = hex::decode(trimmed).context("invalid short_id hex")?;
    let mut out = [0u8; 8];
    out[..decoded.len()].copy_from_slice(&decoded);
    Ok(out)
}

/// Configuration for the native VLESS + REALITY server (`RealityVlessServer`).
#[derive(Debug, Clone)]
pub struct RealityServerConfig {
    /// 32-byte server X25519 private key (zeroized on drop).
    pub private_key: SecretKey32,
    /// Allowed 8-byte short IDs (left-aligned, right-zero-padded).
    pub short_ids: Vec<[u8; 8]>,
    /// Allowed TLS SNI server names (lowercased exact match; trailing dot rejected).
    pub server_names: Vec<String>,
    /// Cover target `"host:port"` (default port 443) used for record-length mimicry and fallback splicing.
    pub dest: String,
    /// Optional clock-skew tolerance in seconds (`0` disables timestamp validation, matching `internal/realityserver`).
    pub max_time_diff_secs: u64,
    /// Optional minimum REALITY client version `[major, minor, patch]`.
    pub min_client_ver: Option<[u8; 3]>,
    /// Optional maximum REALITY client version `[major, minor, patch]`.
    pub max_client_ver: Option<[u8; 3]>,
    /// Whether to allow XTLS-Vision (`xtls-rprx-vision`) addons on TCP streams (default `false` matching F866).
    pub allow_vision: bool,
    /// Reject UDP port 443 (QUIC guard matching `c-core/xhttpd`, default `true`).
    pub reject_udp_443: bool,
    /// Authorized VLESS clients and their per-UUID `max_ips` limits.
    pub clients: Vec<VlessClientSpec>,
    /// Destination SSRF ACL.
    pub acl: DestinationAcl,
    /// Skip local DNS resolution ACL checks (only set `true` when dialing through a remote proxy outbound).
    pub skip_dns_acl: bool,
    /// Optional custom DNS, port-53 forwarding, and SNI/Host sniffing resolution policy.
    pub resolve_opts: TargetResolveOptions,
    /// Max concurrent handshaking, fallback, and active connections (default `512`).
    pub max_concurrent_conns: usize,
}

impl RealityServerConfig {
    pub fn normalized(mut self) -> Result<Self> {
        if self.private_key.is_all_zero() {
            bail!("reality private_key must not be all-zero");
        }
        if self.short_ids.is_empty() {
            bail!("reality server requires at least one short_id");
        }
        let dest_trimmed = self.dest.trim();
        if dest_trimmed.is_empty() {
            bail!("reality dest is required");
        }
        let is_valid_domain_host = |host: &str| -> bool {
            !host.is_empty()
                && host.len() <= 255
                && !host.ends_with('.')
                && host.parse::<IpAddr>().is_err()
                && !host
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b':' | b'/' | b'[' | b']'))
        };
        let dest_target = if let Ok(ip) = dest_trimmed.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, 443))
        } else if let Ok(sa) = dest_trimmed.parse::<SocketAddr>() {
            TargetAddr::Ip(sa)
        } else if let Some(inner) = dest_trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            let ip: Ipv6Addr = inner
                .parse()
                .with_context(|| format!("invalid bracketed IPv6 reality dest '{dest_trimmed}'"))?;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), 443))
        } else if dest_trimmed.starts_with('[') {
            bail!("invalid bracketed reality dest '{dest_trimmed}'");
        } else if let Some((host_part, port_part)) = dest_trimmed.rsplit_once(':') {
            if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid reality dest port in '{dest_trimmed}'");
            }
            let port: u16 = port_part
                .parse()
                .with_context(|| format!("invalid reality dest port in '{dest_trimmed}'"))?;
            if !is_valid_domain_host(host_part) {
                bail!("invalid reality dest host '{host_part}'");
            }
            TargetAddr::Domain(host_part.to_string(), port)
        } else {
            if !is_valid_domain_host(dest_trimmed) {
                bail!("invalid reality dest host '{dest_trimmed}'");
            }
            TargetAddr::Domain(dest_trimmed.to_string(), 443)
        };
        if dest_target.port() == 0 {
            bail!("reality dest port must be non-zero");
        }
        self.dest = dest_target.to_host_port();

        if let (Some(min_v), Some(max_v)) = (self.min_client_ver, self.max_client_ver)
            && min_v > max_v
        {
            bail!("reality min_client_ver must not exceed max_client_ver");
        }

        let mut seen_uuids = std::collections::HashSet::with_capacity(self.clients.len());
        for c in &self.clients {
            if !seen_uuids.insert(c.uuid) {
                bail!("duplicate reality VLESS client UUID '{}'", c.uuid);
            }
        }

        let mut names = Vec::with_capacity(self.server_names.len());
        for s in &self.server_names {
            let clean = s.trim().to_ascii_lowercase();
            if clean.is_empty()
                || clean.len() > 255
                || clean.ends_with('.')
                || clean.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                bail!("invalid reality server_name '{s}'");
            }
            if !names.contains(&clean) {
                names.push(clean);
            }
        }
        if names.is_empty()
            && let TargetAddr::Domain(host, _) = &dest_target
        {
            names.push(host.to_ascii_lowercase());
        }
        if names.is_empty() {
            bail!("reality server requires at least one server_name");
        }
        self.server_names = names;

        if self.max_concurrent_conns == 0 {
            self.max_concurrent_conns = DEFAULT_MAX_CONCURRENT_CONNS;
        } else if self.max_concurrent_conns > MAX_CONCURRENT_CONNS_CAP {
            bail!(
                "reality max_concurrent_conns must be <= {MAX_CONCURRENT_CONNS_CAP}, got {}",
                self.max_concurrent_conns
            );
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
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
                let k: [u8; 16] = key.try_into().map_err(|_| anyhow!("bad aes128 key"))?;
                Ok(AeadCipher::new_aes128_gcm(&k))
            }
            Self::Aes256GcmSha384 => {
                let k: [u8; 32] = key.try_into().map_err(|_| anyhow!("bad aes256 key"))?;
                Ok(AeadCipher::new_aes256_gcm(&k))
            }
            Self::ChaCha20Poly1305Sha256 => {
                let k: [u8; 32] = key.try_into().map_err(|_| anyhow!("bad chacha key"))?;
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

fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        Zeroizing::new(prk.to_vec())
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        Zeroizing::new(prk.to_vec())
    }
}

fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = Zeroizing::new(vec![0u8; len]);
    if suite.is_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret).map_err(|_| anyhow!("invalid sha384 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow!("hkdf-sha384 expand failed"))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| anyhow!("invalid sha256 prk"))?;
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow!("hkdf-sha256 expand failed"))?;
    }
    Ok(out)
}

fn derive_secret(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn tls_hmac(suite: Tls13Suite, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow!("hmac-sha384 key error"))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
            .map_err(|_| anyhow!("hmac-sha256 key error"))?;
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

#[derive(Debug)]
struct ParsedClientHello {
    /// Complete handshake message bytes starting at `0x01` + 3-byte len (no 5-byte TLS record header).
    hs_raw: Vec<u8>,
    client_random: [u8; 32],
    session_id: [u8; 32],
    sni: String,
    tls13_supported: bool,
    x25519_pub: Option<[u8; 32]>,
    mlkem768_ek: Option<Vec<u8>>,
    pq_x25519_pub: Option<[u8; 32]>,
}

/// Parse a TLS `ClientHello` handshake message (without the 5-byte TLS record header).
fn parse_client_hello(hs_raw: Vec<u8>) -> Option<ParsedClientHello> {
    // 4B hs hdr + 2B legacy_ver + 32B random + 1B sid_len
    if hs_raw.len() < 39 || hs_raw[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs_raw[1] as usize) << 16) | ((hs_raw[2] as usize) << 8) | (hs_raw[3] as usize);
    if hs_raw.len() != 4 + hs_len {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hs_raw[6..38]);

    let sid_len = hs_raw[38] as usize;
    if sid_len != 32 || hs_raw.len() < 39 + 32 + 2 {
        return None;
    }
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&hs_raw[39..71]);
    let mut pos = 71;

    // cipher_suites
    if pos + 2 > hs_raw.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs_raw[pos], hs_raw[pos + 1]]) as usize;
    pos += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || pos + cs_len > hs_raw.len() {
        return None;
    }
    pos += cs_len;

    // compression_methods
    if pos + 1 > hs_raw.len() {
        return None;
    }
    let comp_len = hs_raw[pos] as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > hs_raw.len() {
        return None;
    }
    pos += comp_len;

    // extensions
    if pos + 2 > hs_raw.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([hs_raw[pos], hs_raw[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != hs_raw.len() {
        return None;
    }
    let exts_end = pos + exts_len;

    let mut sni = String::new();
    let mut tls13_supported = false;
    let mut x25519_pub = None;
    let mut mlkem768_ek = None;
    let mut pq_x25519_pub = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([hs_raw[pos], hs_raw[pos + 1]]);
        let elen = u16::from_be_bytes([hs_raw[pos + 2], hs_raw[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            return None;
        }
        let edata = &hs_raw[pos..pos + elen];
        pos += elen;

        match etype {
            // server_name (SNI)
            0x0000 => {
                if edata.len() >= 5 {
                    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    if 2 + list_len == edata.len() && edata[2] == 0x00 {
                        let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                        if 5 + nlen <= edata.len()
                            && let Ok(name) = std::str::from_utf8(&edata[5..5 + nlen])
                        {
                            sni = name.to_ascii_lowercase();
                        }
                    }
                }
            }
            // supported_versions
            0x002b => {
                if !edata.is_empty() {
                    let vlen = edata[0] as usize;
                    if 1 + vlen == edata.len() && vlen.is_multiple_of(2) {
                        for chunk in edata[1..].as_chunks::<2>().0 {
                            if *chunk == [0x03, 0x04] {
                                tls13_supported = true;
                            }
                        }
                    }
                }
            }
            // key_share
            0x0033 if edata.len() >= 2 => {
                let ks_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                if 2 + ks_len == edata.len() {
                    let mut kpos = 2;
                    while kpos + 4 <= edata.len() {
                        let group = u16::from_be_bytes([edata[kpos], edata[kpos + 1]]);
                        let klen = u16::from_be_bytes([edata[kpos + 2], edata[kpos + 3]]) as usize;
                        kpos += 4;
                        if kpos + klen > edata.len() {
                            break;
                        }
                        let kdata = &edata[kpos..kpos + klen];
                        kpos += klen;
                        if group == GROUP_X25519 && klen == 32 && x25519_pub.is_none() {
                            let mut k = [0u8; 32];
                            k.copy_from_slice(kdata);
                            x25519_pub = Some(k);
                        } else if group == GROUP_X25519_MLKEM768
                            && klen == MLKEM768_EK_LEN + 32
                            && mlkem768_ek.is_none()
                        {
                            mlkem768_ek = Some(kdata[..MLKEM768_EK_LEN].to_vec());
                            let mut k = [0u8; 32];
                            k.copy_from_slice(&kdata[MLKEM768_EK_LEN..MLKEM768_EK_LEN + 32]);
                            pq_x25519_pub = Some(k);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if pos != exts_end {
        return None;
    }

    Some(ParsedClientHello {
        hs_raw,
        client_random,
        session_id,
        sni,
        tls13_supported,
        x25519_pub,
        mlkem768_ek,
        pq_x25519_pub,
    })
}

/// Authenticated REALITY `SessionId` metadata + derived 32-byte `auth_key`.
struct RealityAuthOk {
    auth_key: SecretKey32,
    #[allow(dead_code)]
    client_ver: [u8; 3],
    #[allow(dead_code)]
    client_time: u32,
    #[allow(dead_code)]
    short_id: [u8; 8],
}

/// Authenticate a parsed `ClientHello` against `cfg` per `github.com/xtls/reality`.
fn authenticate_reality_client_hello(
    ch: &mut ParsedClientHello,
    cfg: &RealityServerConfig,
    now_unix: u64,
) -> Option<RealityAuthOk> {
    if !ch.tls13_supported || ch.sni.is_empty() || ch.sni.ends_with('.') {
        return None;
    }
    if !cfg.server_names.iter().any(|s| s == &ch.sni) {
        return None;
    }
    let peer_pub = ch.x25519_pub.or(ch.pq_x25519_pub)?;

    let server_priv = StaticSecret::from(*cfg.private_key.as_bytes());
    let shared = server_priv.diffie_hellman(&PublicKey::from(peer_pub));
    if !shared.was_contributory() {
        return None;
    }
    let mut shared_bytes = *shared.as_bytes();
    let hk = Hkdf::<Sha256>::new(Some(&ch.client_random[..20]), &shared_bytes);
    shared_bytes.zeroize();
    let mut auth_key_raw = [0u8; 32];
    if hk.expand(b"REALITY", &mut auth_key_raw).is_err() {
        auth_key_raw.zeroize();
        return None;
    }
    let auth_key = SecretKey32::new(auth_key_raw);
    auth_key_raw.zeroize();

    // Decrypt 32-byte SessionId = 16B plaintext || 16B GCM tag using AAD = ClientHello with zeroed SessionId.
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&ch.client_random[20..32]);
    let mut pt = Zeroizing::new([0u8; 16]);
    pt.copy_from_slice(&ch.session_id[..16]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ch.session_id[16..32]);

    ch.hs_raw[39..71].fill(0);
    let cipher = AeadCipher::new_aes256_gcm(auth_key.as_bytes());
    let dec_res = cipher.open_in_place_detached(&nonce, &ch.hs_raw, &mut *pt, &tag);
    // Always restore original SessionId ciphertext into `hs_raw` for the TLS 1.3 transcript!
    ch.hs_raw[39..71].copy_from_slice(&ch.session_id);

    if dec_res.is_err() {
        return None;
    }

    let client_ver = [pt[0], pt[1], pt[2]];
    let client_time = u32::from_be_bytes([pt[4], pt[5], pt[6], pt[7]]);
    let mut short_id = [0u8; 8];
    short_id.copy_from_slice(&pt[8..16]);

    let ver_u32 =
        ((client_ver[0] as u32) << 16) | ((client_ver[1] as u32) << 8) | (client_ver[2] as u32);
    if let Some(min_v) = cfg.min_client_ver {
        let min_u32 = ((min_v[0] as u32) << 16) | ((min_v[1] as u32) << 8) | (min_v[2] as u32);
        if ver_u32 < min_u32 {
            return None;
        }
    }
    if let Some(max_v) = cfg.max_client_ver {
        let max_u32 = ((max_v[0] as u32) << 16) | ((max_v[1] as u32) << 8) | (max_v[2] as u32);
        if ver_u32 > max_u32 {
            return None;
        }
    }
    if cfg.max_time_diff_secs > 0
        && now_unix.abs_diff(u64::from(client_time)) > cfg.max_time_diff_secs
    {
        return None;
    }

    let mut sid_ok = false;
    for allowed in &cfg.short_ids {
        if bool::from(allowed.ct_eq(&short_id)) {
            sid_ok = true;
        }
    }
    if !sid_ok {
        return None;
    }

    Some(RealityAuthOk {
        auth_key,
        client_ver,
        client_time,
        short_id,
    })
}

fn reality_replay_ttl(max_time_diff_secs: u64) -> Duration {
    Duration::from_secs(
        max_time_diff_secs
            .saturating_mul(2)
            .saturating_add(1)
            .max(REALITY_REPLAY_MIN_TTL_SECS),
    )
}

/// Bounded monotonic-clock replay cache for authenticated REALITY ClientHello `session_id`s.
struct RealityReplayCache {
    entries: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl RealityReplayCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Atomically check & record a REALITY `session_id`.
    /// Returns `true` if fresh (inserted), `false` if replayed within `ttl`.
    fn check_and_insert(&mut self, session_id: [u8; 32], now: Instant, ttl: Duration) -> bool {
        while let Some((front_sid, front_ts)) = self.order.front().copied() {
            if now.saturating_duration_since(front_ts) >= ttl {
                self.order.pop_front();
                if self.entries.get(&front_sid).copied() == Some(front_ts) {
                    self.entries.remove(&front_sid);
                }
            } else {
                break;
            }
        }
        if let Some(&prev_ts) = self.entries.get(&session_id) {
            if now.saturating_duration_since(prev_ts) < ttl {
                return false;
            }
            self.entries.remove(&session_id);
        }
        while self.entries.len() >= REALITY_REPLAY_CACHE_CAP
            || self.order.len() >= REALITY_REPLAY_CACHE_CAP * 2
        {
            let Some((old_sid, old_ts)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&old_sid).copied() == Some(old_ts) {
                self.entries.remove(&old_sid);
            }
        }
        self.entries.insert(session_id, now);
        self.order.push_back((session_id, now));
        true
    }
}

#[derive(Debug)]
struct DestServerFlight {
    /// Raw ServerHello handshake bytes (without 5B record header), ready for in-place key_share patching.
    server_hello_hs: Vec<u8>,
    suite: Tls13Suite,
    share_group: u16,
    /// Byte offset inside `server_hello_hs` where the server key_share data starts (32B for X25519, 1120B for PQ).
    share_data_offset: usize,
    /// Whether `dest` sent a middlebox-compatibility ChangeCipherSpec record after ServerHello.
    has_ccs: bool,
    /// Complete encrypted handshake record wire lengths (including 5B TLS record header) observed
    /// from `dest` (`1..=4` records).
    enc_record_lens: [usize; 4],
    enc_record_count: usize,
    /// Optional 5th encrypted record wire length (`NewSessionTicket`) when 4 split handshake records
    /// were followed by a small NST record (`<= MAX_NST_MIMIC_LEN`).
    nst_record_len: usize,
}

#[derive(Debug)]
enum DestFlightParse {
    /// Need more bytes (incomplete SH/CCS/first encrypted record, or partial trailing record).
    NeedMore,
    /// Complete SH + 1..=3 complete encrypted records with no partial trailing bytes; wait briefly
    /// (`DEST_FLIGHT_QUIESCENCE`) for any remaining records before accepting.
    Provisional(DestServerFlight),
    /// Definitively complete (4 split encrypted records, or coalesced single large record).
    Complete(DestServerFlight),
    /// Malformed or non-TLS-1.3 response from `dest`.
    Invalid,
}

/// Inspect `dest`'s TLS 1.3 ServerHello + flight record lengths from `s2c` buffer.
fn try_parse_dest_flight(s2c: &[u8]) -> DestFlightParse {
    let mut off = 0usize;

    // Record 0: ServerHello (0x16 0x03 0x03)
    if s2c.len() < 5 {
        return DestFlightParse::NeedMore;
    }
    if s2c[0] != TLS_REC_HANDSHAKE || s2c[1] != 0x03 || s2c[2] != 0x03 {
        return DestFlightParse::Invalid;
    }
    let sh_rec_len = u16::from_be_bytes([s2c[3], s2c[4]]) as usize;
    let sh_total = 5 + sh_rec_len;
    if sh_rec_len > TLS_MAX_PLAINTEXT || sh_total > MAX_S2C_DEST_BYTES || sh_rec_len < 42 {
        return DestFlightParse::Invalid;
    }
    if s2c.len() < sh_total {
        return DestFlightParse::NeedMore;
    }
    let sh_hs = &s2c[5..sh_total];
    let Some((suite, share_group, share_data_offset, _share_data_len)) =
        parse_dest_server_hello(sh_hs)
    else {
        return DestFlightParse::Invalid;
    };
    off += sh_total;

    // Record 1: optional ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01)
    if s2c.len() < off + 5 {
        return DestFlightParse::NeedMore;
    }
    let mut has_ccs = false;
    if s2c[off] == TLS_REC_CCS {
        if s2c.len() < off + 6 {
            return DestFlightParse::NeedMore;
        }
        if s2c[off + 1..off + 6] != [0x03, 0x03, 0x00, 0x01, 0x01] {
            return DestFlightParse::Invalid;
        }
        has_ccs = true;
        off += 6;
    }

    // Encrypted handshake records (1..=4 records of type 0x17 0x03 0x03).
    let mut enc_record_lens = [0usize; 4];
    let mut enc_record_count = 0usize;
    let mut truncated_by_cap = false;

    while enc_record_count < 4 {
        if off + 5 > MAX_S2C_DEST_BYTES {
            if enc_record_count == 0 {
                return DestFlightParse::Invalid;
            }
            truncated_by_cap = true;
            break;
        }
        if off == s2c.len() {
            break;
        }
        if s2c.len() < off + 5 {
            return DestFlightParse::NeedMore;
        }
        if s2c[off] != TLS_REC_APPDATA || s2c[off + 1] != 0x03 || s2c[off + 2] != 0x03 {
            return DestFlightParse::Invalid;
        }
        let rlen = 5 + u16::from_be_bytes([s2c[off + 3], s2c[off + 4]]) as usize;
        if rlen > TLS_MAX_WIRE_RECORD || rlen > MAX_S2C_DEST_BYTES {
            return DestFlightParse::Invalid;
        }
        if off + rlen > MAX_S2C_DEST_BYTES {
            if enc_record_count == 0 {
                return DestFlightParse::Invalid;
            }
            truncated_by_cap = true;
            break;
        }
        if s2c.len() < off + rlen {
            return DestFlightParse::NeedMore;
        }
        enc_record_lens[enc_record_count] = rlen;
        enc_record_count += 1;
        off += rlen;
    }

    if enc_record_count == 0 {
        return DestFlightParse::NeedMore;
    }

    let mut nst_record_len = 0usize;
    if enc_record_count == 4
        && s2c.len() >= off + 5
        && s2c[off] == TLS_REC_APPDATA
        && s2c[off + 1] == 0x03
        && s2c[off + 2] == 0x03
    {
        let r5_len = 5 + u16::from_be_bytes([s2c[off + 3], s2c[off + 4]]) as usize;
        if (5 + 1 + AEAD_TAG_LEN..=MAX_NST_MIMIC_LEN).contains(&r5_len) {
            nst_record_len = r5_len;
        }
    }

    let flight = DestServerFlight {
        server_hello_hs: sh_hs.to_vec(),
        suite,
        share_group,
        share_data_offset,
        has_ccs,
        enc_record_lens,
        enc_record_count,
        nst_record_len,
    };

    if enc_record_count == 4
        || truncated_by_cap
        || (enc_record_count == 1 && enc_record_lens[0] > 512)
    {
        DestFlightParse::Complete(flight)
    } else {
        DestFlightParse::Provisional(flight)
    }
}

fn parse_dest_server_hello(hs: &[u8]) -> Option<(Tls13Suite, u16, usize, usize)> {
    if hs.len() < 42 || hs[0] != 0x02 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() != 4 + hs_len {
        return None;
    }
    if hs[4..6] != [0x03, 0x03] {
        return None;
    }
    if hs[6..38] == HELLO_RETRY_REQUEST_RANDOM {
        return None;
    }
    let sid_len = hs[38] as usize;
    let mut pos = 39 + sid_len;
    if pos + 5 > hs.len() {
        return None;
    }
    let suite = Tls13Suite::from_u16(u16::from_be_bytes([hs[pos], hs[pos + 1]]))?;
    pos += 2;
    if hs[pos] != 0x00 {
        return None; // compression must be null
    }
    pos += 1;
    let exts_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != hs.len() {
        return None;
    }
    let exts_end = pos + exts_len;
    let mut tls13_ok = false;
    let mut share: Option<(u16, usize, usize)> = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            return None;
        }
        let edata_start = pos;
        let edata = &hs[pos..pos + elen];
        pos += elen;

        match etype {
            0x002b => {
                if edata == [0x03, 0x04] {
                    tls13_ok = true;
                }
            }
            0x0033 => {
                if edata.len() < 4 {
                    return None;
                }
                let group = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if group == GROUP_X25519 && klen == 32 && edata.len() == 36 {
                    share = Some((GROUP_X25519, edata_start + 4, 32));
                } else if group == GROUP_X25519_MLKEM768
                    && klen == MLKEM768_CT_LEN + 32
                    && edata.len() == 4 + MLKEM768_CT_LEN + 32
                {
                    share = Some((GROUP_X25519_MLKEM768, edata_start + 4, MLKEM768_CT_LEN + 32));
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    if pos != exts_end || !tls13_ok {
        return None;
    }
    let (group, offset, len) = share?;
    Some((suite, group, offset, len))
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

/// Construct a minimal valid X.509 v3 DER Ed25519 certificate whose trailing 64-byte signature
/// BIT STRING is set to `HMAC-SHA512(auth_key, ed_pub)` (matching `github.com/xtls/reality`).
pub fn build_reality_x509_der(ed_pub: &[u8; 32], auth_key: &[u8; 32]) -> Result<Vec<u8>> {
    // Ed25519 AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 }
    const ED25519_ALG: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
    // SubjectPublicKeyInfo: SEQUENCE { ED25519_ALG, BIT STRING (0 unused bits, 32B ed_pub) }
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&[
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    spki.extend_from_slice(ed_pub);

    // TBSCertificate: v3, serial 0, alg Ed25519, empty issuer, minimal validity, empty subject, SPKI
    let mut tbs_body = Vec::with_capacity(128);
    tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]); // [0] EXPLICIT version v3 (2)
    tbs_body.extend_from_slice(&[0x02, 0x01, 0x00]); // serialNumber = 0
    tbs_body.extend_from_slice(&ED25519_ALG); // signature
    tbs_body.extend_from_slice(&[0x30, 0x00]); // issuer = empty SEQUENCE
    // validity: GeneralizedTime 00010101000000Z .. 00010101000000Z
    let t = der_tlv(0x18, b"00010101000000Z");
    let mut val_body = Vec::with_capacity(t.len() * 2);
    val_body.extend_from_slice(&t);
    val_body.extend_from_slice(&t);
    tbs_body.extend_from_slice(&der_tlv(0x30, &val_body));
    tbs_body.extend_from_slice(&[0x30, 0x00]); // subject = empty SEQUENCE
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .map_err(|_| anyhow!("hmac-sha512 init failed"))?;
    mac.update(ed_pub);
    let sig_hmac = mac.finalize().into_bytes();

    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00); // 0 unused bits
    sig_bits.extend_from_slice(&sig_hmac);
    let sig_tlv = der_tlv(0x03, &sig_bits);

    let mut cert_body = Vec::with_capacity(tbs.len() + ED25519_ALG.len() + sig_tlv.len());
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&ED25519_ALG);
    cert_body.extend_from_slice(&sig_tlv);
    Ok(der_tlv(0x30, &cert_body))
}

fn wrap_tls_handshake_msg(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

/// Seal one TLS 1.3 encrypted record, optionally padding inner plaintext with trailing `0x00`
/// bytes so total wire record length matches `target_wire_len` (when `target_wire_len > 0`).
fn seal_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    inner_type: u8,
    payload: &[u8],
    target_wire_len: usize,
) -> Result<Vec<u8>> {
    // Wire record = 5B header + payload + 1B inner_type + pad + 16B tag
    let min_wire = 5 + payload.len() + 1 + AEAD_TAG_LEN;
    let pad = if target_wire_len > 0 {
        if target_wire_len < min_wire {
            bail!(
                "REALITY mimicry record too small (need >= {min_wire}, dest had {target_wire_len})"
            );
        }
        target_wire_len - min_wire
    } else {
        0
    };
    if payload.len() + 1 + pad > TLS_MAX_PLAINTEXT + 1 {
        bail!("TLS 1.3 record inner plaintext exceeds RFC 8446 limit");
    }
    let ct_len = payload.len() + 1 + pad + AEAD_TAG_LEN;
    let aad = [
        TLS_REC_APPDATA,
        0x03,
        0x03,
        ((ct_len >> 8) & 0xff) as u8,
        (ct_len & 0xff) as u8,
    ];
    let mut out = Vec::with_capacity(5 + ct_len);
    out.extend_from_slice(&aad);
    out.extend_from_slice(payload);
    out.push(inner_type);
    out.resize(out.len() + pad, 0);

    let nonce = tls13_record_nonce(iv, *seq);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| anyhow!("TLS 1.3 write sequence overflow"))?;
    let tag = cipher
        .seal_in_place_detached(&nonce, &aad, &mut out[5..])
        .map_err(|_| anyhow!("TLS 1.3 AEAD seal failed"))?;
    out.extend_from_slice(&tag);
    Ok(out)
}

async fn read_tls_record_handshake(stream: &mut TcpStream) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > TLS_MAX_CIPHERTEXT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS record exceeds maximum length",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr, body))
}

fn open_tls13_record(
    cipher: &AeadCipher,
    iv: &[u8; AEAD_NONCE_LEN],
    seq: &mut u64,
    hdr: [u8; 5],
    mut body: Vec<u8>,
) -> io::Result<(u8, Vec<u8>)> {
    if hdr[0] != TLS_REC_APPDATA || hdr[1] != 0x03 || hdr[2] != 0x03 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TLS 1.3 encrypted record header",
        ));
    }
    if body.len() < AEAD_TAG_LEN + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 encrypted record truncated",
        ));
    }
    let ct_len = body.len();
    if ct_len - AEAD_TAG_LEN > TLS_MAX_PLAINTEXT + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 inner plaintext exceeds RFC 8446 limit",
        ));
    }
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&body[ct_len - AEAD_TAG_LEN..]);
    body.truncate(ct_len - AEAD_TAG_LEN);

    let nonce = tls13_record_nonce(iv, *seq);
    *seq = seq
        .checked_add(1)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 read seq overflow"))?;
    cipher
        .open_in_place_detached(&nonce, &hdr, &mut body, &tag)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 bad record MAC"))?;

    // Strip trailing RFC 8446 zero padding to find inner content type.
    while body.last() == Some(&0) {
        body.pop();
    }
    let Some(inner_type) = body.pop() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS 1.3 empty inner plaintext",
        ));
    };
    Ok((inner_type, body))
}

/// Cancel-safe event yielded by [`Tls13ServerStream::read_event`].
enum TlsReadEvent {
    Data(Vec<u8>),
    /// Peer sent `KeyUpdate(update_requested = 1)`; caller must invoke `send_key_update_reply`.
    KeyUpdateRequested,
    Eof,
}

/// Read half of a split TLS 1.3 server stream with explicit support for RFC 8446 ApplicationData,
/// KeyUpdate, and XTLS-Vision direct raw-TCP splice switch.
struct Tls13ServerReadHalf {
    tcp: OwnedReadHalf,
    suite: Tls13Suite,
    read_secret: Zeroizing<Vec<u8>>,
    read_cipher: AeadCipher,
    read_iv: [u8; AEAD_NONCE_LEN],
    read_seq: u64,
    key_updates: usize,
    useless_records: usize,
    raw_in: Vec<u8>,
    raw_in_pos: usize,
    read_direct: bool,
    write_direct_flag: Arc<AtomicBool>,
    eof: bool,
}

impl Drop for Tls13ServerReadHalf {
    fn drop(&mut self) {
        self.read_iv.zeroize();
    }
}

/// Write half of a split TLS 1.3 server stream supporting concurrent full-duplex operation.
struct Tls13ServerWriteHalf {
    tcp: OwnedWriteHalf,
    suite: Tls13Suite,
    write_secret: Zeroizing<Vec<u8>>,
    write_cipher: AeadCipher,
    write_iv: [u8; AEAD_NONCE_LEN],
    write_seq: u64,
    write_direct_flag: Arc<AtomicBool>,
}

impl Drop for Tls13ServerWriteHalf {
    fn drop(&mut self) {
        self.write_iv.zeroize();
    }
}

/// Cancel-safe TLS 1.3 server stream backed by independent read/write halves so bidirectional
/// relays can run full-duplex without backpressure deadlocks.
struct Tls13ServerStream {
    rd: Tls13ServerReadHalf,
    wr: Tls13ServerWriteHalf,
}

impl Tls13ServerStream {
    fn into_split(self) -> (Tls13ServerReadHalf, Tls13ServerWriteHalf) {
        (self.rd, self.wr)
    }

    async fn read_event(&mut self) -> io::Result<TlsReadEvent> {
        self.rd.read_event().await
    }

    async fn send_key_update_reply(&mut self, stop: &CancellationToken) -> io::Result<()> {
        self.wr.send_key_update_reply(stop).await
    }

    async fn write_app_data(&mut self, data: &[u8]) -> io::Result<()> {
        self.wr.write_app_data(data).await
    }

    async fn send_close_notify(&mut self, stop: &CancellationToken) {
        self.wr.send_close_notify(stop).await
    }
}

impl Tls13ServerReadHalf {
    /// Cancel-safe TLS 1.3 read suitable for use inside `tokio::select!`.
    /// Buffers raw incoming bytes inside `self.raw_in` so dropping the future never loses
    /// partial record headers or ciphertext bytes, and consumes at most one TLS record per call
    /// so XTLS-Vision `read_direct` never eats a following raw inner TLS record.
    async fn read_event(&mut self) -> io::Result<TlsReadEvent> {
        if self.eof {
            return Ok(TlsReadEvent::Eof);
        }
        if self.read_direct {
            if self.raw_in_pos < self.raw_in.len() {
                let data = self.raw_in[self.raw_in_pos..].to_vec();
                self.raw_in.clear();
                self.raw_in_pos = 0;
                return Ok(TlsReadEvent::Data(data));
            }
            let mut buf = vec![0u8; 16_384];
            let n = self.tcp.read(&mut buf).await?;
            buf.truncate(n);
            if n == 0 {
                self.eof = true;
                return Ok(TlsReadEvent::Eof);
            }
            return Ok(TlsReadEvent::Data(buf));
        }

        loop {
            let avail = self.raw_in.len() - self.raw_in_pos;
            if avail >= 5 {
                let hdr: [u8; 5] = self.raw_in[self.raw_in_pos..self.raw_in_pos + 5]
                    .try_into()
                    .unwrap();
                let rec_type = hdr[0];
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if len > TLS_MAX_CIPHERTEXT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS record exceeds maximum length",
                    ));
                }
                if avail >= 5 + len {
                    let body = self.raw_in[self.raw_in_pos + 5..self.raw_in_pos + 5 + len].to_vec();
                    self.raw_in_pos += 5 + len;
                    if self.raw_in_pos == self.raw_in.len() {
                        self.raw_in.clear();
                        self.raw_in_pos = 0;
                    } else if self.raw_in_pos >= 8192 {
                        self.raw_in.drain(..self.raw_in_pos);
                        self.raw_in_pos = 0;
                    }

                    match rec_type {
                        TLS_REC_CCS => {
                            self.useless_records += 1;
                            if self.useless_records > MAX_USELESS_RECORDS {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "too many TLS CCS records",
                                ));
                            }
                            continue;
                        }
                        TLS_REC_ALERT => {
                            // RFC 8446 §5: post-handshake alerts MUST be encrypted inside 0x17.
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected plaintext TLS alert after handshake",
                            ));
                        }
                        TLS_REC_APPDATA => {
                            let (inner_type, plain) = open_tls13_record(
                                &self.read_cipher,
                                &self.read_iv,
                                &mut self.read_seq,
                                hdr,
                                body,
                            )?;
                            match inner_type {
                                TLS_REC_APPDATA => {
                                    if plain.is_empty() {
                                        self.useless_records += 1;
                                        if self.useless_records > MAX_USELESS_RECORDS {
                                            return Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "too many empty TLS application records",
                                            ));
                                        }
                                        continue;
                                    }
                                    self.useless_records = 0;
                                    return Ok(TlsReadEvent::Data(plain));
                                }
                                TLS_REC_ALERT => {
                                    if plain.len() >= 2 && plain[1] == 0 {
                                        // close_notify
                                        self.eof = true;
                                        return Ok(TlsReadEvent::Eof);
                                    }
                                    return Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "TLS peer alert",
                                    ));
                                }
                                TLS_REC_HANDSHAKE => {
                                    // Handle RFC 8446 §4.6.3 KeyUpdate (type 24)
                                    if plain.len() == 5
                                        && plain[0] == 24
                                        && plain[1..4] == [0, 0, 1]
                                    {
                                        if plain[4] > 1 {
                                            return Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "invalid TLS KeyUpdate request value",
                                            ));
                                        }
                                        self.key_updates += 1;
                                        if self.key_updates > MAX_KEY_UPDATES {
                                            return Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "excessive TLS KeyUpdate messages",
                                            ));
                                        }
                                        let next_read = hkdf_expand_label(
                                            self.suite,
                                            &self.read_secret,
                                            b"traffic upd",
                                            &[],
                                            self.suite.hash_len(),
                                        )
                                        .map_err(io::Error::other)?;
                                        let (rc, riv) = derive_traffic_keys(self.suite, &next_read)
                                            .map_err(io::Error::other)?;
                                        self.read_secret = next_read;
                                        self.read_cipher = rc;
                                        self.read_iv = riv;
                                        self.read_seq = 0;

                                        if plain[4] == 1 {
                                            if self.write_direct_flag.load(Ordering::Acquire) {
                                                return Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "TLS KeyUpdate requested after Vision direct switch",
                                                ));
                                            }
                                            // Defer write outside cancel-sensitive read_event()!
                                            return Ok(TlsReadEvent::KeyUpdateRequested);
                                        }
                                        continue;
                                    }
                                    self.useless_records += 1;
                                    if self.useless_records > MAX_USELESS_RECORDS {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "too many unexpected post-handshake TLS records",
                                        ));
                                    }
                                    continue;
                                }
                                _ => {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected TLS 1.3 inner record type",
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected outer TLS record type",
                            ));
                        }
                    }
                }
            }

            // Cancel-safe raw TCP read into `self.raw_in` (heap buffer keeps `handle_conn` future small).
            let mut tmp = vec![0u8; 4096];
            let n = self.tcp.read(&mut tmp).await?;
            if n == 0 {
                if self.raw_in_pos == self.raw_in.len() {
                    self.eof = true;
                    return Ok(TlsReadEvent::Eof);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TLS 1.3 record at EOF",
                ));
            }
            self.raw_in.extend_from_slice(&tmp[..n]);
        }
    }
}

impl Tls13ServerWriteHalf {
    fn is_write_direct(&self) -> bool {
        self.write_direct_flag.load(Ordering::Acquire)
    }

    fn set_write_direct(&mut self) {
        self.write_direct_flag.store(true, Ordering::Release);
    }

    /// Send `KeyUpdate(update_not_requested = 0)` and rotate write traffic keys atomically
    /// with bounded timeout and cancellation (called outside `tokio::select!`).
    async fn send_key_update_reply(&mut self, stop: &CancellationToken) -> io::Result<()> {
        if self.is_write_direct() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot send TLS KeyUpdate in Vision direct mode",
            ));
        }
        let ku = [24u8, 0, 0, 1, 0];
        let rec = seal_tls13_record(
            &self.write_cipher,
            &self.write_iv,
            &mut self.write_seq,
            TLS_REC_HANDSHAKE,
            &ku,
            0,
        )
        .map_err(io::Error::other)?;
        match cancel_or_timeout(RELAY_WRITE_TIMEOUT, stop, async {
            self.tcp.write_all(&rec).await?;
            self.tcp.flush().await
        })
        .await
        {
            Some(Ok(())) => {}
            Some(Err(e)) => return Err(e),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "cancelled during KeyUpdate reply",
                ));
            }
        }
        let next_write = hkdf_expand_label(
            self.suite,
            &self.write_secret,
            b"traffic upd",
            &[],
            self.suite.hash_len(),
        )
        .map_err(io::Error::other)?;
        let (wc, wiv) = derive_traffic_keys(self.suite, &next_write).map_err(io::Error::other)?;
        self.write_secret = next_write;
        self.write_cipher = wc;
        self.write_iv = wiv;
        self.write_seq = 0;
        Ok(())
    }

    async fn write_app_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.is_write_direct() {
            self.tcp.write_all(data).await?;
            return self.tcp.flush().await;
        }
        for chunk in data.chunks(TLS_MAX_PLAINTEXT) {
            let rec = seal_tls13_record(
                &self.write_cipher,
                &self.write_iv,
                &mut self.write_seq,
                TLS_REC_APPDATA,
                chunk,
                0,
            )
            .map_err(io::Error::other)?;
            self.tcp.write_all(&rec).await?;
        }
        self.tcp.flush().await
    }

    async fn send_close_notify(&mut self, stop: &CancellationToken) {
        if stop.is_cancelled() {
            return;
        }
        let _ = cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, stop, async {
            if !self.is_write_direct()
                && let Ok(rec) = seal_tls13_record(
                    &self.write_cipher,
                    &self.write_iv,
                    &mut self.write_seq,
                    TLS_REC_ALERT,
                    &[1, 0], // warning, close_notify
                    0,
                )
            {
                let _ = self.tcp.write_all(&rec).await;
                let _ = self.tcp.flush().await;
            }
            let _ = self.tcp.shutdown().await;
            Ok(())
        })
        .await;
    }
}

enum ClientHelloReadErr {
    /// Peer sent non-TLS or non-ClientHello bytes (buffered in `raw_wire`) -> eligible for cover fallback.
    ProtocolMismatch(Vec<u8>),
    /// Client closed before sending bytes, EOF mid-record, or TCP error -> close immediately without dialing `dest`.
    IoOrEof,
}

/// Read complete ClientHello from `client` into memory BEFORE dialing `dest`, so empty TCP probes
/// never trigger outbound connections to the cover host. Returns `(raw_wire_bytes, handshake_payload)`.
async fn read_client_hello_buffered(
    client: &mut TcpStream,
) -> std::result::Result<(Vec<u8>, Vec<u8>), ClientHelloReadErr> {
    let mut raw_wire: Vec<u8> = Vec::with_capacity(1024);
    let mut hs_buf: Vec<u8> = Vec::with_capacity(1024);
    let mut expected_total: Option<usize> = None;
    let mut first_record = true;

    loop {
        let mut hdr = [0u8; 5];
        if first_record {
            first_record = false;
            // Read initial byte(s) first so a short non-TLS probe (<5B) triggers fallback
            // without waiting for 5 bytes, while a 0-byte EOF returns `IoOrEof` (no `dest` dial).
            let mut have = 0usize;
            while have < 5 {
                let n = match client.read(&mut hdr[have..]).await {
                    Ok(n) => n,
                    Err(_) => return Err(ClientHelloReadErr::IoOrEof),
                };
                if n == 0 {
                    if raw_wire.is_empty() {
                        return Err(ClientHelloReadErr::IoOrEof);
                    }
                    return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
                }
                raw_wire.extend_from_slice(&hdr[have..have + n]);
                have += n;
                if raw_wire[0] != TLS_REC_HANDSHAKE || (have >= 2 && raw_wire[1] != 0x03) {
                    return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
                }
            }
        } else {
            if client.read_exact(&mut hdr).await.is_err() {
                return Err(ClientHelloReadErr::IoOrEof);
            }
            raw_wire.extend_from_slice(&hdr);
            if hdr[0] != TLS_REC_HANDSHAKE || hdr[1] != 0x03 {
                return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
            }
        }

        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len == 0 || hs_buf.len().saturating_add(rec_len) > MAX_CLIENT_HELLO_BYTES {
            return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
        }
        let mut rec_body = vec![0u8; rec_len];
        if client.read_exact(&mut rec_body).await.is_err() {
            return Err(ClientHelloReadErr::IoOrEof);
        }
        raw_wire.extend_from_slice(&rec_body);
        hs_buf.extend_from_slice(&rec_body);

        if expected_total.is_none() && hs_buf.len() >= 4 {
            if hs_buf[0] != 0x01 {
                return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
            }
            let hs_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            let total = 4 + hs_len;
            if total > MAX_CLIENT_HELLO_BYTES {
                return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
            }
            expected_total = Some(total);
        }
        if let Some(total) = expected_total {
            if hs_buf.len() > total {
                // Keep exact ClientHello message bytes (trailing messages are invalid for REALITY).
                return Err(ClientHelloReadErr::ProtocolMismatch(raw_wire));
            }
            if hs_buf.len() == total {
                return Ok((raw_wire, hs_buf));
            }
        }
    }
}

/// Dial cover `dest` and write already-buffered client bytes (bounded by `DEST_DIAL_TIMEOUT` / `HANDSHAKE_TIMEOUT`).
async fn dial_dest_and_mirror(
    outbound: &Arc<dyn Outbound>,
    dest_target: &TargetAddr,
    raw_wire: &[u8],
    shutdown: &CancellationToken,
) -> Option<ProxyStream> {
    let mut dest = match tokio::select! {
        biased;
        _ = shutdown.cancelled() => return None,
        res = timeout(DEST_DIAL_TIMEOUT, outbound.dial_tcp(dest_target)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return None,
    };
    let ok = matches!(
        cancel_or_timeout(HANDSHAKE_TIMEOUT, shutdown, async {
            dest.write_all(raw_wire).await?;
            dest.flush().await
        })
        .await,
        Some(Ok(()))
    );
    if ok { Some(dest) } else { None }
}

/// Transparent bidirectional TCP splice between `client` and cover `dest`, preserving half-close
/// and cancelling the sibling direction immediately on I/O error or idle expiry.
async fn run_cover_fallback_splice(
    mut client: TcpStream,
    mut dest: ProxyStream,
    s2c_saved: Vec<u8>,
    shutdown: CancellationToken,
) {
    if !s2c_saved.is_empty() {
        let write_ok = matches!(
            cancel_or_timeout(HANDSHAKE_TIMEOUT, &shutdown, async {
                dest.flush().await?;
                client.write_all(&s2c_saved).await?;
                client.flush().await
            })
            .await,
            Some(Ok(()))
        );
        if !write_ok {
            return;
        }
    }

    let (mut cli_rd, mut cli_wr) = client.into_split();
    let (mut dst_rd, mut dst_wr) = tokio::io::split(dest);
    let fb_stop = shutdown.child_token();
    let idle = Arc::new(IdleTracker::new());
    idle.touch();

    let stop_c2d = fb_stop.clone();
    let idle_c2d = Arc::clone(&idle);
    let c2d = async move {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_c2d.cancelled() => break,
                _ = wait_idle_expired(&idle_c2d, FALLBACK_IDLE_TIMEOUT, &stop_c2d) => {
                    stop_c2d.cancel();
                    break;
                }
                r = cli_rd.read(&mut buf) => match r {
                    Ok(0) => {
                        let _ =
                            cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &stop_c2d, dst_wr.shutdown())
                                .await;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        stop_c2d.cancel();
                        break;
                    }
                }
            };
            idle_c2d.touch();
            if !matches!(
                cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2d, async {
                    dst_wr.write_all(&buf[..n]).await?;
                    dst_wr.flush().await
                })
                .await,
                Some(Ok(()))
            ) {
                stop_c2d.cancel();
                break;
            }
        }
    };
    let stop_d2c = fb_stop.clone();
    let idle_d2c = Arc::clone(&idle);
    let d2c = async move {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_d2c.cancelled() => break,
                _ = wait_idle_expired(&idle_d2c, FALLBACK_IDLE_TIMEOUT, &stop_d2c) => {
                    stop_d2c.cancel();
                    break;
                }
                r = dst_rd.read(&mut buf) => match r {
                    Ok(0) => {
                        let _ =
                            cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &stop_d2c, cli_wr.shutdown())
                                .await;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        stop_d2c.cancel();
                        break;
                    }
                }
            };
            idle_d2c.touch();
            if !matches!(
                cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_d2c, cli_wr.write_all(&buf[..n]))
                    .await,
                Some(Ok(()))
            ) {
                stop_d2c.cancel();
                break;
            }
        }
    };
    let _ = timeout(FALLBACK_MAX_DURATION, async {
        tokio::join!(c2d, d2c);
    })
    .await;
    fb_stop.cancel();
}

/// Complete the REALITY TLS 1.3 server handshake (or transparently splice to `dest` on auth/flight failure).
/// Releases `preauth_permit` before entering cover fallback so 60s fallbacks never starve pre-auth slots.
#[allow(clippy::too_many_arguments)]
async fn accept_reality_or_fallback(
    mut client: TcpStream,
    config: &RwLock<RealityServerConfig>,
    outbound: &Arc<dyn Outbound>,
    preauth_permit: OwnedSemaphorePermit,
    fallback_sem: &Arc<Semaphore>,
    replay_cache: &Mutex<RealityReplayCache>,
    now_unix: u64,
    shutdown: CancellationToken,
) -> Result<Option<(Tls13ServerStream, OwnedSemaphorePermit)>> {
    let dest_target = {
        let r = config.read().unwrap_or_else(|e| e.into_inner());
        TargetAddr::parse_host_port(&r.dest)?
    };

    // 1. Read initial client bytes / ClientHello BEFORE dialing cover `dest`, so empty TCP probes
    //    close immediately without amplifying outbound connections to `dest`.
    let ch_res = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(None),
        res = timeout(HANDSHAKE_TIMEOUT, read_client_hello_buffered(&mut client)) => res,
    };
    let (raw_wire, ch_hs_raw) = match ch_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(ClientHelloReadErr::ProtocolMismatch(raw_wire))) => {
            // Release preauth permit BEFORE cover dial + 60s cover fallback splice!
            drop(preauth_permit);
            if let Ok(_fb) = fallback_sem.clone().try_acquire_owned()
                && let Some(dest) =
                    dial_dest_and_mirror(outbound, &dest_target, &raw_wire, &shutdown).await
            {
                Box::pin(run_cover_fallback_splice(
                    client,
                    dest,
                    Vec::new(),
                    shutdown,
                ))
                .await;
            }
            return Ok(None);
        }
        Ok(Err(ClientHelloReadErr::IoOrEof)) | Err(_) => {
            // Timeout / empty EOF / truncated ClientHello -> close immediately without dialing `dest`.
            return Ok(None);
        }
    };

    // 2. Parse & authenticate REALITY ClientHello locally BEFORE dialing cover `dest`,
    //    so unauthenticated TLS probes drop `preauth_permit` and check `fallback_sem`
    //    before triggering any outbound dial to `dest`.
    let mut parsed_ch = match parse_client_hello(ch_hs_raw) {
        Some(ch) => ch,
        None => {
            drop(preauth_permit);
            if let Ok(_fb) = fallback_sem.clone().try_acquire_owned()
                && let Some(dest) =
                    dial_dest_and_mirror(outbound, &dest_target, &raw_wire, &shutdown).await
            {
                Box::pin(run_cover_fallback_splice(
                    client,
                    dest,
                    Vec::new(),
                    shutdown,
                ))
                .await;
            }
            return Ok(None);
        }
    };
    let (auth_opt, replay_ttl, dest_target) = {
        let r = config.read().unwrap_or_else(|e| e.into_inner());
        let a = authenticate_reality_client_hello(&mut parsed_ch, &r, now_unix);
        let ttl = reality_replay_ttl(r.max_time_diff_secs);
        let dt = TargetAddr::parse_host_port(&r.dest).unwrap_or(dest_target);
        (a, ttl, dt)
    };
    let auth = match auth_opt {
        Some(a) => a,
        None => {
            drop(preauth_permit);
            if let Ok(_fb) = fallback_sem.clone().try_acquire_owned()
                && let Some(dest) =
                    dial_dest_and_mirror(outbound, &dest_target, &raw_wire, &shutdown).await
            {
                Box::pin(run_cover_fallback_splice(
                    client,
                    dest,
                    Vec::new(),
                    shutdown,
                ))
                .await;
            }
            return Ok(None);
        }
    };

    // 2b. Reject replayed ClientHello session_ids atomically so captured handshakes cannot starve
    //     `preauth_sem` or act as an active-probe oracle; replayed probes fall back to `dest`.
    let is_fresh = {
        let mut cache = replay_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.check_and_insert(parsed_ch.session_id, Instant::now(), replay_ttl)
    };
    if !is_fresh {
        drop(preauth_permit);
        if let Ok(_fb) = fallback_sem.clone().try_acquire_owned()
            && let Some(dest) =
                dial_dest_and_mirror(outbound, &dest_target, &raw_wire, &shutdown).await
        {
            Box::pin(run_cover_fallback_splice(
                client,
                dest,
                Vec::new(),
                shutdown,
            ))
            .await;
        }
        return Ok(None);
    }

    // 3. Authenticated REALITY client: dial cover `dest` directly (without consuming `fallback_sem`)
    //    and mirror exact raw ClientHello bytes to it.
    let Some(mut dest) = dial_dest_and_mirror(outbound, &dest_target, &raw_wire, &shutdown).await
    else {
        return Ok(None);
    };

    // 4. Read `dest`'s server flight into `s2c_saved` (up to 17 KiB) to mirror ServerHello + record lengths.
    //    If `dest` sends 2-3 encrypted records (e.g. coalesced Cert+CV+Finished or split cert chain),
    //    use a short inter-record quiescence window once >= 1 complete encrypted record has arrived
    //    so handshakes complete promptly without stalling for the full 10s `HANDSHAKE_TIMEOUT`.
    let mut s2c_saved = Vec::with_capacity(4096);
    let mut tmp = vec![0u8; 4096];
    let flight_deadline = TokioInstant::now() + HANDSHAKE_TIMEOUT;
    let dest_flight = loop {
        let (provisional, quiescence) = match try_parse_dest_flight(&s2c_saved) {
            DestFlightParse::Complete(flight) => break Some(flight),
            DestFlightParse::Provisional(flight) => {
                let q = if flight.enc_record_count == 1 {
                    DEST_FLIGHT_SINGLE_SMALL_QUIESCENCE
                } else {
                    DEST_FLIGHT_QUIESCENCE
                };
                (Some(flight), Some(q))
            }
            DestFlightParse::NeedMore => (None, None),
            DestFlightParse::Invalid => break None,
        };
        if s2c_saved.len() >= MAX_S2C_DEST_BYTES {
            break provisional;
        }
        let want = tmp.len().min(MAX_S2C_DEST_BYTES - s2c_saved.len());
        let step_deadline = match quiescence {
            Some(q) => flight_deadline.min(TokioInstant::now() + q),
            None => flight_deadline,
        };
        let read_res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(None),
            r = tokio::time::timeout_at(step_deadline, dest.read(&mut tmp[..want])) => r,
        };
        match read_res {
            Ok(Ok(n)) if n > 0 => s2c_saved.extend_from_slice(&tmp[..n]),
            Ok(Ok(_)) => break provisional,
            Ok(Err(_)) => break None,
            Err(_) => break provisional,
        }
    };

    let Some(mut flight) = dest_flight else {
        drop(preauth_permit);
        if let Ok(_fb) = fallback_sem.clone().try_acquire_owned() {
            Box::pin(run_cover_fallback_splice(client, dest, s2c_saved, shutdown)).await;
        }
        return Ok(None);
    };

    // 5. Perform ephemeral key exchange matching `dest`'s chosen group and patch ServerHello in-place.
    let mut eph_priv_raw = [0u8; 32];
    awgm_crypto::random_bytes(&mut eph_priv_raw)?;
    let eph_secret = StaticSecret::from(eph_priv_raw);
    eph_priv_raw.zeroize();
    let eph_pub = PublicKey::from(&eph_secret).to_bytes();

    let shared_secret: Zeroizing<Vec<u8>> = match flight.share_group {
        GROUP_X25519 => {
            let Some(cli_pub) = parsed_ch.x25519_pub else {
                drop(preauth_permit);
                if let Ok(_fb) = fallback_sem.clone().try_acquire_owned() {
                    Box::pin(run_cover_fallback_splice(client, dest, s2c_saved, shutdown)).await;
                }
                return Ok(None);
            };
            let ss = eph_secret.diffie_hellman(&PublicKey::from(cli_pub));
            if !ss.was_contributory() {
                return Ok(None);
            }
            flight.server_hello_hs[flight.share_data_offset..flight.share_data_offset + 32]
                .copy_from_slice(&eph_pub);
            Zeroizing::new(ss.as_bytes().to_vec())
        }
        GROUP_X25519_MLKEM768 => {
            let (Some(ek_bytes), Some(cli_pq_x_pub)) =
                (parsed_ch.mlkem768_ek.as_deref(), parsed_ch.pq_x25519_pub)
            else {
                drop(preauth_permit);
                if let Ok(_fb) = fallback_sem.clone().try_acquire_owned() {
                    Box::pin(run_cover_fallback_splice(client, dest, s2c_saved, shutdown)).await;
                }
                return Ok(None);
            };
            // FIPS 203 §7.2 encapsulation-key modulus check: every 12-bit coefficient in t_hat must be < 3329.
            if ek_bytes.len() != MLKEM768_EK_LEN
                || ek_bytes[..1152].as_chunks::<3>().0.iter().any(|b| {
                    let c0 = (b[0] as u16) | (((b[1] & 0x0f) as u16) << 8);
                    let c1 = ((b[1] >> 4) as u16) | ((b[2] as u16) << 4);
                    c0 >= 3329 || c1 >= 3329
                })
            {
                return Ok(None);
            }
            let ek_arr =
                Encoded::<ml_kem::kem::EncapsulationKey<MlKem768Params>>::try_from(ek_bytes)
                    .map_err(|_| anyhow!("invalid client ML-KEM-768 encapsulation key"))?;
            let ek = ml_kem::kem::EncapsulationKey::<MlKem768Params>::from_bytes(&ek_arr);
            let (ct, mut pq_ss) = ek
                .encapsulate(&mut OsRng)
                .map_err(|_| anyhow!("ML-KEM-768 encapsulation failed"))?;
            let mut combined = Zeroizing::new(Vec::with_capacity(64));
            combined.extend_from_slice(pq_ss.as_slice());
            pq_ss.as_mut_slice().zeroize();
            let x_ss = eph_secret.diffie_hellman(&PublicKey::from(cli_pq_x_pub));
            if !x_ss.was_contributory() {
                return Ok(None);
            }
            let off = flight.share_data_offset;
            flight.server_hello_hs[off..off + MLKEM768_CT_LEN].copy_from_slice(ct.as_slice());
            flight.server_hello_hs[off + MLKEM768_CT_LEN..off + MLKEM768_CT_LEN + 32]
                .copy_from_slice(&eph_pub);
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        _ => {
            drop(preauth_permit);
            if let Ok(_fb) = fallback_sem.clone().try_acquire_owned() {
                Box::pin(run_cover_fallback_splice(client, dest, s2c_saved, shutdown)).await;
            }
            return Ok(None);
        }
    };

    // Drop `dest` once we commit to answering as REALITY.
    drop(dest);
    drop(s2c_saved);

    // 5. Compute RFC 8446 key schedule and build server flight.
    let suite = flight.suite;
    let mut transcript = Transcript::new();
    transcript.update(&parsed_ch.hs_raw);
    transcript.update(&flight.server_hello_hs);
    let ch_sh_hash = transcript.hash(suite);

    let zeros = vec![0u8; suite.hash_len()];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let derived_early = derive_secret(suite, &early_secret, b"derived", &empty_hash(suite))?;
    let hs_secret = hkdf_extract(suite, &derived_early, &shared_secret);

    let cli_hs_secret = derive_secret(suite, &hs_secret, b"c hs traffic", &ch_sh_hash)?;
    let srv_hs_secret = derive_secret(suite, &hs_secret, b"s hs traffic", &ch_sh_hash)?;
    let (cli_hs_cipher, cli_hs_iv) = derive_traffic_keys(suite, &cli_hs_secret)?;
    let (srv_hs_cipher, srv_hs_iv) = derive_traffic_keys(suite, &srv_hs_secret)?;

    // Build EncryptedExtensions (empty), Certificate (HMAC-SHA512 signed Ed25519 DER), CertificateVerify, Finished.
    let ee_msg = wrap_tls_handshake_msg(0x08, &[0x00, 0x00]);
    transcript.update(&ee_msg);

    let mut ed_seed = [0u8; 32];
    awgm_crypto::random_bytes(&mut ed_seed)?;
    let ed_key = SigningKey::from_bytes(&ed_seed);
    ed_seed.zeroize();
    let ed_pub = ed_key.verifying_key().to_bytes();
    let cert_der = build_reality_x509_der(&ed_pub, auth.auth_key.as_bytes())?;

    // Certificate message: ctx_len(0) | list_len(3B) | cert_len(3B) | der | cert_exts_len(2B=0)
    let entry_len = 3 + cert_der.len() + 2;
    let mut cert_body = Vec::with_capacity(1 + 3 + entry_len);
    cert_body.push(0x00);
    cert_body.push(((entry_len >> 16) & 0xff) as u8);
    cert_body.push(((entry_len >> 8) & 0xff) as u8);
    cert_body.push((entry_len & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 16) & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 8) & 0xff) as u8);
    cert_body.push((cert_der.len() & 0xff) as u8);
    cert_body.extend_from_slice(&cert_der);
    cert_body.extend_from_slice(&[0x00, 0x00]);
    let cert_msg = wrap_tls_handshake_msg(0x0b, &cert_body);
    transcript.update(&cert_msg);

    // CertificateVerify: Ed25519 (0x0807) over RFC 8446 §4.4.3 server context
    let cv_hash = transcript.hash(suite);
    let mut cv_input = Vec::with_capacity(64 + 34 + cv_hash.len());
    cv_input.extend_from_slice(&[0x20u8; 64]);
    cv_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    cv_input.extend_from_slice(&cv_hash);
    let cv_sig = ed_key.sign(&cv_input).to_bytes();
    let mut cv_body = Vec::with_capacity(4 + 64);
    cv_body.extend_from_slice(&0x0807u16.to_be_bytes());
    cv_body.extend_from_slice(&64u16.to_be_bytes());
    cv_body.extend_from_slice(&cv_sig);
    let cv_msg = wrap_tls_handshake_msg(0x0f, &cv_body);
    transcript.update(&cv_msg);

    // Server Finished
    let srv_fin_key = hkdf_expand_label(suite, &srv_hs_secret, b"finished", &[], suite.hash_len())?;
    let srv_fin_hash = transcript.hash(suite);
    let srv_fin_mac = tls_hmac(suite, &srv_fin_key, &srv_fin_hash)?;
    let fin_msg = wrap_tls_handshake_msg(0x14, &srv_fin_mac);
    transcript.update(&fin_msg);
    let server_fin_transcript = transcript.hash(suite);

    // Master secret & Application Traffic Secrets
    let derived_hs = derive_secret(suite, &hs_secret, b"derived", &empty_hash(suite))?;
    let master_secret = hkdf_extract(suite, &derived_hs, &zeros);
    let cli_app_secret = derive_secret(
        suite,
        &master_secret,
        b"c ap traffic",
        &server_fin_transcript,
    )?;
    let srv_app_secret = derive_secret(
        suite,
        &master_secret,
        b"s ap traffic",
        &server_fin_transcript,
    )?;
    let (cli_app_cipher, cli_app_iv) = derive_traffic_keys(suite, &cli_app_secret)?;
    let (srv_app_cipher, srv_app_iv) = derive_traffic_keys(suite, &srv_app_secret)?;

    // Assemble server wire flight (buffered into a single write flush).
    let est_cap = 5
        + flight.server_hello_hs.len()
        + usize::from(flight.has_ccs) * 6
        + flight.enc_record_lens[..flight.enc_record_count]
            .iter()
            .sum::<usize>()
        + flight.nst_record_len;
    let mut out_flight = Vec::with_capacity(est_cap.max(2048));
    // Plaintext ServerHello record
    out_flight.push(TLS_REC_HANDSHAKE);
    out_flight.extend_from_slice(&[0x03, 0x03]);
    out_flight.extend_from_slice(&(flight.server_hello_hs.len() as u16).to_be_bytes());
    out_flight.extend_from_slice(&flight.server_hello_hs);
    // Dummy ChangeCipherSpec (if dest sent CCS)
    if flight.has_ccs {
        out_flight.extend_from_slice(&[TLS_REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }

    let mut srv_hs_seq = 0u64;
    let mut emit_hs_record = |payload: &[u8], target_len: usize| -> Result<()> {
        let min_wire = 5 + payload.len() + 1 + AEAD_TAG_LEN;
        let eff_len = if (min_wire..=TLS_MAX_WIRE_RECORD).contains(&target_len) {
            target_len
        } else {
            0
        };
        let rec = seal_tls13_record(
            &srv_hs_cipher,
            &srv_hs_iv,
            &mut srv_hs_seq,
            TLS_REC_HANDSHAKE,
            payload,
            eff_len,
        )?;
        out_flight.extend_from_slice(&rec);
        Ok(())
    };

    match flight.enc_record_count {
        1 => {
            let mut combined =
                Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + fin_msg.len());
            combined.extend_from_slice(&ee_msg);
            combined.extend_from_slice(&cert_msg);
            combined.extend_from_slice(&cv_msg);
            combined.extend_from_slice(&fin_msg);
            emit_hs_record(&combined, flight.enc_record_lens[0])?;
        }
        2 => {
            if flight.enc_record_lens[0] <= 512 {
                emit_hs_record(&ee_msg, flight.enc_record_lens[0])?;
                let mut rest = Vec::with_capacity(cert_msg.len() + cv_msg.len() + fin_msg.len());
                rest.extend_from_slice(&cert_msg);
                rest.extend_from_slice(&cv_msg);
                rest.extend_from_slice(&fin_msg);
                emit_hs_record(&rest, flight.enc_record_lens[1])?;
            } else {
                let mut first = Vec::with_capacity(ee_msg.len() + cert_msg.len());
                first.extend_from_slice(&ee_msg);
                first.extend_from_slice(&cert_msg);
                emit_hs_record(&first, flight.enc_record_lens[0])?;
                let mut second = Vec::with_capacity(cv_msg.len() + fin_msg.len());
                second.extend_from_slice(&cv_msg);
                second.extend_from_slice(&fin_msg);
                emit_hs_record(&second, flight.enc_record_lens[1])?;
            }
        }
        3 => {
            emit_hs_record(&ee_msg, flight.enc_record_lens[0])?;
            emit_hs_record(&cert_msg, flight.enc_record_lens[1])?;
            let mut tail = Vec::with_capacity(cv_msg.len() + fin_msg.len());
            tail.extend_from_slice(&cv_msg);
            tail.extend_from_slice(&fin_msg);
            emit_hs_record(&tail, flight.enc_record_lens[2])?;
        }
        _ => {
            emit_hs_record(&ee_msg, flight.enc_record_lens[0])?;
            emit_hs_record(&cert_msg, flight.enc_record_lens[1])?;
            emit_hs_record(&cv_msg, flight.enc_record_lens[2])?;
            emit_hs_record(&fin_msg, flight.enc_record_lens[3])?;
        }
    }

    let mut srv_app_seq = 0u64;
    if (5 + 1 + AEAD_TAG_LEN..=MAX_NST_MIMIC_LEN).contains(&flight.nst_record_len) {
        // Mimic in-flight NewSessionTicket via an encrypted empty ApplicationData record.
        let nst_mimic = seal_tls13_record(
            &srv_app_cipher,
            &srv_app_iv,
            &mut srv_app_seq,
            TLS_REC_APPDATA,
            &[],
            flight.nst_record_len,
        )?;
        out_flight.extend_from_slice(&nst_mimic);
    }

    tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(None),
        res = timeout(HANDSHAKE_TIMEOUT, async {
            client.write_all(&out_flight).await?;
            client.flush().await
        }) => {
            res.map_err(|_| anyhow!("REALITY server flight write timeout"))??;
        }
    }

    // 6. Read & verify Client Finished (skipping dummy CCS records).
    let cli_fin_key = hkdf_expand_label(suite, &cli_hs_secret, b"finished", &[], suite.hash_len())?;
    let expected_cli_fin = tls_hmac(suite, &cli_fin_key, &server_fin_transcript)?;

    let mut cli_hs_seq = 0u64;
    let mut useless = 0usize;
    let fin_deadline = TokioInstant::now() + HANDSHAKE_TIMEOUT;
    loop {
        let (hdr, body) = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(None),
            res = tokio::time::timeout_at(fin_deadline, read_tls_record_handshake(&mut client)) => {
                res.map_err(|_| anyhow!("REALITY client Finished timeout"))??
            }
        };
        let rec_type = hdr[0];
        if rec_type == TLS_REC_CCS {
            useless += 1;
            if useless > MAX_USELESS_RECORDS {
                bail!("too many client CCS records before Finished");
            }
            continue;
        }
        if rec_type != TLS_REC_APPDATA {
            bail!("unexpected record type {rec_type:#x} waiting for client Finished");
        }
        let (inner_type, plain) =
            open_tls13_record(&cli_hs_cipher, &cli_hs_iv, &mut cli_hs_seq, hdr, body)?;
        if inner_type != TLS_REC_HANDSHAKE
            || plain.len() != 4 + expected_cli_fin.len()
            || plain[0] != 0x14
        {
            bail!("invalid client Finished message");
        }
        let got_len =
            ((plain[1] as usize) << 16) | ((plain[2] as usize) << 8) | (plain[3] as usize);
        if got_len != expected_cli_fin.len() || !bool::from(plain[4..].ct_eq(&expected_cli_fin)) {
            bail!("client Finished verify_data mismatch");
        }
        break;
    }

    let (tcp_rd, tcp_wr) = client.into_split();
    let write_direct_flag = Arc::new(AtomicBool::new(false));
    Ok(Some((
        Tls13ServerStream {
            rd: Tls13ServerReadHalf {
                tcp: tcp_rd,
                suite,
                read_secret: cli_app_secret,
                read_cipher: cli_app_cipher,
                read_iv: cli_app_iv,
                read_seq: 0,
                key_updates: 0,
                useless_records: 0,
                raw_in: Vec::new(),
                raw_in_pos: 0,
                read_direct: false,
                write_direct_flag: Arc::clone(&write_direct_flag),
                eof: false,
            },
            wr: Tls13ServerWriteHalf {
                tcp: tcp_wr,
                suite,
                write_secret: srv_app_secret,
                write_cipher: srv_app_cipher,
                write_iv: srv_app_iv,
                write_seq: srv_app_seq,
                write_direct_flag,
            },
        },
        preauth_permit,
    )))
}

/// Pre-validated REALITY configuration ready for infallible hot-reload commit.
pub struct PreparedRealityReload {
    cfg: RealityServerConfig,
}

/// Native VLESS + REALITY server backed by `ServerClientGuard` and `awgm_proto::Outbound`.
pub struct RealityVlessServer {
    config: RwLock<RealityServerConfig>,
    reload_mu: Mutex<()>,
    replay_cache: Mutex<RealityReplayCache>,
    guard: Arc<ServerClientGuard>,
    outbound: Arc<dyn Outbound>,
    conn_sem: Arc<Semaphore>,
    preauth_sem: Arc<Semaphore>,
    fallback_sem: Arc<Semaphore>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl RealityVlessServer {
    pub fn new(
        config: RealityServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>> {
        Self::with_clock(
            config,
            guard,
            outbound,
            Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            }),
        )
    }

    pub fn with_clock(
        config: RealityServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Arc<Self>> {
        let cfg = config.normalized()?;
        let max_conns = cfg.max_concurrent_conns;
        let specs = client_specs(&cfg.clients);
        guard.sync_clients(&specs);
        Ok(Arc::new(Self {
            config: RwLock::new(cfg),
            reload_mu: Mutex::new(()),
            replay_cache: Mutex::new(RealityReplayCache::new()),
            guard,
            outbound,
            conn_sem: Arc::new(Semaphore::new(max_conns)),
            preauth_sem: Arc::new(Semaphore::new(MAX_PREAUTH_HANDSHAKES)),
            fallback_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_FALLBACKS)),
            clock,
        }))
    }

    pub fn guard(&self) -> &Arc<ServerClientGuard> {
        &self.guard
    }

    /// Pre-validate a REALITY config for two-phase atomic hot-reload.
    pub fn prepare_reload(config: RealityServerConfig) -> Result<PreparedRealityReload> {
        let cfg = config.normalized()?;
        Ok(PreparedRealityReload { cfg })
    }

    /// Infallibly install a pre-validated REALITY config and kick removed VLESS clients.
    pub fn apply_prepared_reload(&self, prepared: PreparedRealityReload) {
        let cfg = prepared.cfg;
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        let specs = client_specs(&cfg.clients);
        self.guard.sync_clients(&specs);
        let removed: Vec<String> = {
            let mut w = self.config.write().unwrap_or_else(|e| e.into_inner());
            let new_ids: HashMap<String, ()> = cfg
                .clients
                .iter()
                .map(|c| (normalize_client_id(&c.canonical_id()), ()))
                .collect();
            let old_removed: Vec<String> = w
                .clients
                .iter()
                .map(|c| normalize_client_id(&c.canonical_id()))
                .filter(|id| !new_ids.contains_key(id))
                .collect();
            *w = cfg;
            old_removed
        };
        for cid in removed {
            self.guard.kick_client(&cid, false);
        }
    }

    /// Hot-reload REALITY server config & VLESS clients, kicking removed clients immediately.
    pub fn reload_config(&self, config: RealityServerConfig) -> Result<()> {
        let prepared = Self::prepare_reload(config)?;
        self.apply_prepared_reload(prepared);
        Ok(())
    }

    fn is_client_authorized(&self, uuid: Uuid) -> bool {
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        r.clients
            .iter()
            .any(|c| bool::from(c.uuid.as_bytes().ct_eq(uuid.as_bytes())))
    }

    /// Accept loop serving REALITY+VLESS connections on `listener` until `shutdown` is cancelled.
    pub async fn serve_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                res = listener.accept() => match res {
                    Ok((stream, peer)) => {
                        let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let srv = Arc::clone(self);
                        let peer_ip = peer.ip().to_string();
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = srv.handle_conn(stream, &peer_ip, conn_shutdown).await;
                        });
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = shutdown.cancelled() => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => {}
                        }
                    }
                }
            }
        }
    }

    /// Handle one incoming TCP connection (REALITY handshake or cover fallback -> VLESS TCP/UDP/MUX).
    pub async fn handle_conn(
        &self,
        stream: TcpStream,
        peer_ip: &str,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            return Ok(());
        };

        // Never clone `RealityServerConfig` (or its X25519 `private_key`) onto connection tasks;
        // `accept_reality_or_fallback` reads live config synchronously under a brief read lock.
        let now_unix = (self.clock)();
        let Some((mut tls, preauth_permit)) = accept_reality_or_fallback(
            stream,
            &self.config,
            &self.outbound,
            preauth_permit,
            &self.fallback_sem,
            &self.replay_cache,
            now_unix,
            shutdown.clone(),
        )
        .await?
        else {
            return Ok(());
        };

        // Read VLESS v0 header over decrypted TLS 1.3 stream against live `clients` & `allow_vision`.
        let mut hdr_buf = Vec::with_capacity(512);
        let hdr_deadline = TokioInstant::now() + HANDSHAKE_TIMEOUT;
        let parsed = loop {
            let parse_res = {
                let r = self.config.read().unwrap_or_else(|e| e.into_inner());
                parse_vless_header_ex(&hdr_buf, &r.clients, r.allow_vision, true)
            };
            match parse_res {
                Ok(req) => break req,
                Err(VlessParseError::NeedMoreData) => {
                    if hdr_buf.len() >= 1024 {
                        tls.send_close_notify(&shutdown).await;
                        return Ok(());
                    }
                    let ev = match tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        r = tokio::time::timeout_at(hdr_deadline, tls.read_event()) => r,
                    } {
                        Ok(Ok(e)) => e,
                        _ => return Ok(()),
                    };
                    match ev {
                        TlsReadEvent::Data(c) => hdr_buf.extend_from_slice(&c),
                        TlsReadEvent::KeyUpdateRequested => {
                            if tls.send_key_update_reply(&shutdown).await.is_err() {
                                return Ok(());
                            }
                        }
                        TlsReadEvent::Eof => return Ok(()),
                    }
                }
                Err(_) => {
                    tls.send_close_notify(&shutdown).await;
                    return Ok(());
                }
            }
        };

        let initial_payload = hdr_buf[parsed.header_len..].to_vec();
        drop(hdr_buf);

        let cid = parsed.client_uuid.hyphenated().to_string();
        if !self.is_client_authorized(parsed.client_uuid) {
            tls.send_close_notify(&shutdown).await;
            return Ok(());
        }
        let Ok(lease) = self.guard.acquire(&cid, peer_ip, ConnKind::Direct) else {
            tls.send_close_notify(&shutdown).await;
            return Ok(());
        };
        if !self.is_client_authorized(parsed.client_uuid) {
            tls.send_close_notify(&shutdown).await;
            return Ok(());
        }
        drop(preauth_permit);

        let (stop, _stop_guard) = link_cancellation(lease.cancel_token(), shutdown);

        match parsed.command {
            VLESS_CMD_TCP => {
                let target = parsed.target.expect("TCP request must carry target");
                let (acl, skip_dns_acl, resolve_opts) = {
                    let r = self.config.read().unwrap_or_else(|e| e.into_inner());
                    (r.acl, r.skip_dns_acl, r.resolve_opts.clone())
                };
                self.handle_vless_tcp(
                    tls,
                    target,
                    initial_payload,
                    parsed.flow.is_some(),
                    *parsed.client_uuid.as_bytes(),
                    acl,
                    skip_dns_acl,
                    resolve_opts,
                    &lease,
                    stop,
                )
                .await
            }
            VLESS_CMD_UDP => {
                let target = parsed.target.expect("UDP request must carry target");
                let (acl, skip_dns_acl, resolve_opts, reject_udp_443) = {
                    let r = self.config.read().unwrap_or_else(|e| e.into_inner());
                    (
                        r.acl,
                        r.skip_dns_acl,
                        r.resolve_opts.clone(),
                        r.reject_udp_443,
                    )
                };
                if reject_udp_443 && target.port() == 443 {
                    let _ = cancel_or_timeout(
                        CLOSE_NOTIFY_TIMEOUT,
                        &stop,
                        tls.write_app_data(&[0x00, 0x00]),
                    )
                    .await;
                    tls.send_close_notify(&stop).await;
                    return Ok(());
                }
                self.handle_vless_udp(
                    tls,
                    target,
                    initial_payload,
                    acl,
                    skip_dns_acl,
                    resolve_opts,
                    &lease,
                    stop,
                )
                .await
            }
            VLESS_CMD_MUX => {
                self.handle_vless_mux(
                    tls,
                    initial_payload,
                    parsed.flow.is_some(),
                    *parsed.client_uuid.as_bytes(),
                    &lease,
                    stop,
                )
                .await
            }
            _ => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_vless_tcp(
        &self,
        mut tls: Tls13ServerStream,
        target: TargetAddr,
        mut initial_payload: Vec<u8>,
        use_vision: bool,
        client_uuid_bytes: [u8; 16],
        acl: DestinationAcl,
        skip_dns_acl: bool,
        resolve_opts: TargetResolveOptions,
        lease: &ClientLease,
        stop: CancellationToken,
    ) -> Result<()> {
        let mut initial_c2u_eof = false;
        // Defer-dial SNI/Host sniffing when the VLESS header arrived without piggybacked TLS/HTTP payload.
        if initial_payload.is_empty()
            && crate::util::should_defer_dial_for_sniff(&target, &resolve_opts)
        {
            let sniff_deadline = TokioInstant::now() + crate::util::SNIFF_DEFER_TIMEOUT;
            loop {
                let res = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    r = timeout_at(sniff_deadline, tls.read_event()) => r,
                };
                match res {
                    Ok(Ok(TlsReadEvent::Data(data))) => {
                        if !data.is_empty() {
                            initial_payload.extend_from_slice(&data);
                            break;
                        }
                    }
                    Ok(Ok(TlsReadEvent::KeyUpdateRequested)) => {
                        if tls.send_key_update_reply(&stop).await.is_err() {
                            return Ok(());
                        }
                    }
                    Ok(Ok(TlsReadEvent::Eof)) => {
                        initial_c2u_eof = true;
                        break;
                    }
                    Ok(Err(_)) => return Ok(()),
                    Err(_) => break,
                }
            }
        }
        let sniff_buf: Option<Vec<u8>> = if resolve_opts.sniff_override
            && use_vision
            && !initial_payload.is_empty()
            && matches!(target, TargetAddr::Ip(_))
        {
            let mut probe_vision = VisionState::new(client_uuid_bytes);
            let mut unwrapped = Vec::new();
            if probe_vision
                .unwrap_into(&initial_payload, &mut unwrapped)
                .is_ok()
                && !unwrapped.is_empty()
            {
                Some(unwrapped)
            } else {
                None
            }
        } else {
            None
        };
        let sniff_slice = if let Some(ref unwrapped) = sniff_buf {
            Some(unwrapped.as_slice())
        } else if !use_vision && !initial_payload.is_empty() {
            Some(initial_payload.as_slice())
        } else {
            None
        };
        let deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
        let targets = match tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            r = timeout_at(
                deadline,
                resolve_and_check_targets_with_options(
                    &target,
                    sniff_slice,
                    acl,
                    skip_dns_acl,
                    &resolve_opts,
                ),
            ) => r,
        } {
            Ok(Ok(t)) => t,
            _ => {
                let _ = cancel_or_timeout(
                    CLOSE_NOTIFY_TIMEOUT,
                    &stop,
                    tls.write_app_data(&[0x00, 0x00]),
                )
                .await;
                tls.send_close_notify(&stop).await;
                return Ok(());
            }
        };
        drop(sniff_buf);
        drop(resolve_opts);
        let Some(upstream) =
            dial_tcp_targets(self.outbound.as_ref(), &targets, deadline, &stop).await
        else {
            let _ = cancel_or_timeout(
                CLOSE_NOTIFY_TIMEOUT,
                &stop,
                tls.write_app_data(&[0x00, 0x00]),
            )
            .await;
            tls.send_close_notify(&stop).await;
            return Ok(());
        };

        let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
        let (mut tls_rd, mut tls_wr) = tls.into_split();
        let vision =
            use_vision.then(|| Arc::new(Mutex::new(VisionState::new_server(client_uuid_bytes))));

        // Forward initial piggybacked uplink bytes before starting concurrent full-duplex tasks.
        if !initial_payload.is_empty() {
            let to_send = if let Some(ref v_mu) = vision {
                let mut unwrapped = Vec::new();
                let unwrap_ok = {
                    let mut v = v_mu.lock().unwrap_or_else(|e| e.into_inner());
                    if v.unwrap_into(&initial_payload, &mut unwrapped).is_err() {
                        false
                    } else {
                        if v.recv_direct {
                            tls_rd.read_direct = true;
                        }
                        if !unwrapped.is_empty() {
                            v.filter_client_hello(&unwrapped);
                        }
                        true
                    }
                };
                if !unwrap_ok {
                    tls_wr.send_close_notify(&stop).await;
                    return Ok(());
                }
                unwrapped
            } else {
                initial_payload
            };
            if !to_send.is_empty() {
                if !matches!(
                    cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                        up_wr.write_all(&to_send).await?;
                        up_wr.flush().await
                    })
                    .await,
                    Some(Ok(()))
                ) {
                    tls_wr.send_close_notify(&stop).await;
                    return Ok(());
                }
                lease.record_activity(to_send.len() as u64, 0);
            }
        }

        let idle = Arc::new(IdleTracker::new());
        idle.touch();
        let idle_mode = Arc::new(AtomicU8::new(if initial_c2u_eof {
            RELAY_IDLE_HALF_CLOSED
        } else {
            RELAY_IDLE_ACTIVE
        }));
        let idle_notify = Arc::new(Notify::new());
        let relay_cancel = stop.child_token();
        let (ku_tx, mut ku_rx) = mpsc::channel::<()>(MAX_KEY_UPDATES);

        let c2u_fut = {
            let idle = Arc::clone(&idle);
            let idle_mode = Arc::clone(&idle_mode);
            let idle_notify = Arc::clone(&idle_notify);
            let cancel = relay_cancel.clone();
            let vision = vision.clone();
            async move {
                if initial_c2u_eof {
                    if let Some(ref v_mu) = vision {
                        let mut rem_pre = Vec::new();
                        let flushed = {
                            let mut v = v_mu.lock().unwrap_or_else(|e| e.into_inner());
                            v.flush_eof_pre(&mut rem_pre)
                        };
                        if flushed && !rem_pre.is_empty() {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &cancel, async {
                                up_wr.write_all(&rem_pre).await?;
                                up_wr.flush().await
                            })
                            .await;
                            lease.record_activity(rem_pre.len() as u64, 0);
                        }
                    }
                    let _ =
                        cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &cancel, up_wr.shutdown()).await;
                    return;
                }
                loop {
                    let c_res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        r = tls_rd.read_event() => r,
                    };
                    match c_res {
                        Ok(TlsReadEvent::Eof) => {
                            idle.touch();
                            if let Some(ref v_mu) = vision {
                                let mut rem_pre = Vec::new();
                                let flushed = {
                                    let mut v = v_mu.lock().unwrap_or_else(|e| e.into_inner());
                                    v.flush_eof_pre(&mut rem_pre)
                                };
                                if flushed && !rem_pre.is_empty() {
                                    let _ =
                                        cancel_or_timeout(RELAY_WRITE_TIMEOUT, &cancel, async {
                                            up_wr.write_all(&rem_pre).await?;
                                            up_wr.flush().await
                                        })
                                        .await;
                                    lease.record_activity(rem_pre.len() as u64, 0);
                                }
                            }
                            let _ =
                                cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &cancel, up_wr.shutdown())
                                    .await;
                            idle_mode.store(RELAY_IDLE_HALF_CLOSED, Ordering::Release);
                            idle_notify.notify_waiters();
                            break;
                        }
                        Ok(TlsReadEvent::KeyUpdateRequested) => {
                            idle.touch();
                            if matches!(ku_tx.try_send(()), Err(mpsc::error::TrySendError::Full(_)))
                            {
                                cancel.cancel();
                                break;
                            }
                        }
                        Ok(TlsReadEvent::Data(chunk)) => {
                            idle.touch();
                            let plain = if let Some(ref v_mu) = vision {
                                let mut out = Vec::with_capacity(chunk.len());
                                let ok = {
                                    let mut v = v_mu.lock().unwrap_or_else(|e| e.into_inner());
                                    if v.unwrap_into(&chunk, &mut out).is_err() {
                                        false
                                    } else {
                                        if v.recv_direct {
                                            tls_rd.read_direct = true;
                                        }
                                        if !out.is_empty() {
                                            v.filter_client_hello(&out);
                                        }
                                        true
                                    }
                                };
                                if !ok {
                                    cancel.cancel();
                                    break;
                                }
                                out
                            } else {
                                chunk
                            };
                            if !plain.is_empty() {
                                if !matches!(
                                    cancel_or_timeout(RELAY_WRITE_TIMEOUT, &cancel, async {
                                        up_wr.write_all(&plain).await?;
                                        up_wr.flush().await
                                    })
                                    .await,
                                    Some(Ok(()))
                                ) {
                                    cancel.cancel();
                                    break;
                                }
                                lease.record_activity(plain.len() as u64, 0);
                            }
                        }
                        Err(_) => {
                            cancel.cancel();
                            break;
                        }
                    }
                }
            }
        };

        let u2c_fut = {
            let idle = Arc::clone(&idle);
            let idle_mode = Arc::clone(&idle_mode);
            let idle_notify = Arc::clone(&idle_notify);
            let cancel = relay_cancel.clone();
            let stop_close = stop.clone();
            async move {
                let mut up_buf = vec![0u8; 16_384];
                let mut resp_hdr_sent = false;
                let mut ku_closed = false;
                let mut sent_close = false;
                let mut write_broken = false;
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        ku = ku_rx.recv(), if !ku_closed => match ku {
                            Some(()) => {
                                idle.touch();
                                if tls_wr.send_key_update_reply(&cancel).await.is_err() {
                                    write_broken = true;
                                    cancel.cancel();
                                    break;
                                }
                            }
                            None => ku_closed = true,
                        },
                        u_res = up_rd.read(&mut up_buf) => match u_res {
                            Ok(0) => {
                                idle.touch();
                                if !resp_hdr_sent {
                                    let _ = cancel_or_timeout(
                                        CLOSE_NOTIFY_TIMEOUT,
                                        &stop_close,
                                        tls_wr.write_app_data(&[0x00, 0x00]),
                                    )
                                    .await;
                                }
                                tls_wr.send_close_notify(&stop_close).await;
                                sent_close = true;
                                idle_mode.store(RELAY_IDLE_HALF_CLOSED, Ordering::Release);
                                idle_notify.notify_waiters();
                                break;
                            }
                            Ok(n) => {
                                idle.touch();
                                let payload = &up_buf[..n];
                                let mut to_write = Vec::with_capacity(n + 64);
                                if !resp_hdr_sent {
                                    to_write.extend_from_slice(&[0x00, 0x00]);
                                    resp_hdr_sent = true;
                                }
                                let switch_now = if let Some(ref v_mu) = vision {
                                    let mut wrapped = Vec::with_capacity(n + 32);
                                    let (did_wrap, sw) = {
                                        let mut v = v_mu.lock().unwrap_or_else(|e| e.into_inner());
                                        let did = v.wrap(payload, true, &mut wrapped);
                                        let sw = std::mem::take(&mut v.tx_switch_direct);
                                        (did, sw)
                                    };
                                    if did_wrap {
                                        to_write.extend_from_slice(&wrapped);
                                    } else {
                                        to_write.extend_from_slice(payload);
                                    }
                                    sw
                                } else {
                                    to_write.extend_from_slice(payload);
                                    false
                                };
                                if !matches!(
                                    cancel_or_timeout(
                                        RELAY_WRITE_TIMEOUT,
                                        &cancel,
                                        tls_wr.write_app_data(&to_write),
                                    )
                                    .await,
                                    Some(Ok(()))
                                ) {
                                    write_broken = true;
                                    cancel.cancel();
                                    break;
                                }
                                if switch_now {
                                    tls_wr.set_write_direct();
                                }
                                lease.record_activity(0, n as u64);
                            }
                            Err(_) => {
                                cancel.cancel();
                                break;
                            }
                        }
                    }
                }
                if !sent_close && !write_broken {
                    tls_wr.send_close_notify(&stop_close).await;
                }
            }
        };

        let watchdog_stop = relay_cancel.child_token();
        let watchdog = async {
            wait_relay_idle(&idle, &idle_mode, &idle_notify, &watchdog_stop).await;
            if !watchdog_stop.is_cancelled() {
                relay_cancel.cancel();
            }
        };
        let relay = async {
            tokio::join!(c2u_fut, u2c_fut);
            watchdog_stop.cancel();
        };
        tokio::join!(relay, watchdog);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_vless_udp(
        &self,
        mut tls: Tls13ServerStream,
        target: TargetAddr,
        initial_payload: Vec<u8>,
        acl: DestinationAcl,
        skip_dns_acl: bool,
        resolve_opts: TargetResolveOptions,
        lease: &ClientLease,
        stop: CancellationToken,
    ) -> Result<()> {
        let deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
        let targets = match tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            r = timeout_at(
                deadline,
                resolve_and_check_targets_with_options(&target, None, acl, skip_dns_acl, &resolve_opts),
            ) => r,
        } {
            Ok(Ok(t)) => t,
            _ => {
                let _ = cancel_or_timeout(
                    CLOSE_NOTIFY_TIMEOUT,
                    &stop,
                    tls.write_app_data(&[0x00, 0x00]),
                )
                .await;
                tls.send_close_notify(&stop).await;
                return Ok(());
            }
        };
        drop(resolve_opts);
        let Some((pkt_stream, resolved_target)) =
            dial_udp_targets(self.outbound.as_ref(), &targets, deadline, &stop).await
        else {
            let _ = cancel_or_timeout(
                CLOSE_NOTIFY_TIMEOUT,
                &stop,
                tls.write_app_data(&[0x00, 0x00]),
            )
            .await;
            tls.send_close_notify(&stop).await;
            return Ok(());
        };

        let mut acc = initial_payload;
        let mut resp_hdr_sent = false;
        let mut empty_frames = 0usize;
        let mut uplink_eof = false;
        let mut udp_buf = vec![0u8; 65_535];
        let idle = IdleTracker::new();
        idle.touch();

        loop {
            // Drain complete `[u16_be len][datagram]` frames from `acc`.
            let mut framed_err = false;
            while acc.len() >= 2 {
                let dlen = u16::from_be_bytes([acc[0], acc[1]]) as usize;
                if acc.len() < 2 + dlen {
                    break;
                }
                if dlen == 0 {
                    acc.drain(..2);
                    empty_frames += 1;
                    if empty_frames > MAX_CONSECUTIVE_EMPTY_UDP_FRAMES {
                        framed_err = true;
                        break;
                    }
                    continue;
                }
                empty_frames = 0;
                let pkt: Vec<u8> = acc.drain(..2 + dlen).skip(2).collect();
                if !matches!(
                    cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                        pkt_stream
                            .send_to(&pkt, &resolved_target)
                            .await
                            .map_err(io::Error::other)?;
                        Ok(())
                    })
                    .await,
                    Some(Ok(()))
                ) {
                    framed_err = true;
                    break;
                }
                idle.touch();
                lease.record_activity(pkt.len() as u64, 0);
            }
            if framed_err {
                break;
            }

            if stop.is_cancelled() {
                break;
            }
            let cur_timeout = if uplink_eof {
                UDP_HALF_CLOSE_GRACE
            } else {
                UDP_IDLE_TIMEOUT
            };
            let Some(rem) = idle.remaining(cur_timeout) else {
                break;
            };

            // Fair randomized select avoids starving UDP downlink reads under heavy uplink.
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(rem) => break,
                c_res = tls.read_event(), if !uplink_eof => match c_res {
                    Ok(TlsReadEvent::Eof) => {
                        uplink_eof = true;
                        idle.touch();
                    }
                    Ok(TlsReadEvent::KeyUpdateRequested) => {
                        idle.touch();
                        if tls.send_key_update_reply(&stop).await.is_err() {
                            break;
                        }
                    }
                    Ok(TlsReadEvent::Data(chunk)) => {
                        if acc.len().saturating_add(chunk.len()) > MAX_UDP_ACC_BYTES {
                            break;
                        }
                        acc.extend_from_slice(&chunk);
                        idle.touch();
                    }
                    Err(_) => break,
                },
                u_res = pkt_stream.recv_from(&mut udp_buf) => match u_res {
                    Ok((n, _src)) => {
                        if n == 0 || n > u16::MAX as usize {
                            continue;
                        }
                        idle.touch();
                        let mut frame = Vec::with_capacity(4 + n);
                        if !resp_hdr_sent {
                            frame.extend_from_slice(&[0x00, 0x00]);
                            resp_hdr_sent = true;
                        }
                        frame.extend_from_slice(&(n as u16).to_be_bytes());
                        frame.extend_from_slice(&udp_buf[..n]);
                        if !matches!(
                            cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, tls.write_app_data(&frame)).await,
                            Some(Ok(()))
                        ) {
                            break;
                        }
                        lease.record_activity(0, n as u64);
                    }
                    Err(_) => break,
                }
            }
        }
        if !resp_hdr_sent {
            let _ = cancel_or_timeout(
                CLOSE_NOTIFY_TIMEOUT,
                &stop,
                tls.write_app_data(&[0x00, 0x00]),
            )
            .await;
        }
        tls.send_close_notify(&stop).await;
        Ok(())
    }

    /// VLESS Mux.Cool / XUDP (`0x03`) handler supporting up to `MUX_MAX_SUBS = 32` concurrent
    /// TCP and UDP sub-sessions over one REALITY TLS 1.3 connection (with optional XTLS-Vision framing).
    /// Runs full-duplex with split TLS read/write halves and bounded per-connection uplink/downlink byte budgets.
    async fn handle_vless_mux(
        &self,
        mut tls: Tls13ServerStream,
        initial_payload: Vec<u8>,
        use_vision: bool,
        client_uuid_bytes: [u8; 16],
        lease: &ClientLease,
        stop: CancellationToken,
    ) -> Result<()> {
        const MUX_TCP_COALESCE_SIZE: usize = 16 * 1024;

        let mut vision_rx =
            use_vision.then(|| VisionState::new_with_direct(client_uuid_bytes, false));
        let mut vision_tx =
            use_vision.then(|| VisionState::new_with_direct(client_uuid_bytes, false));
        let mut acc = if let Some(ref mut v) = vision_rx {
            let mut unwrapped = Vec::with_capacity(initial_payload.len());
            if !initial_payload.is_empty()
                && v.unwrap_into(&initial_payload, &mut unwrapped).is_err()
            {
                tls.send_close_notify(&stop).await;
                return Ok(());
            }
            if unwrapped.len() > 256 * 1024 {
                tls.send_close_notify(&stop).await;
                return Ok(());
            }
            unwrapped
        } else {
            initial_payload
        };

        let (mut tls_rd, mut tls_wr) = tls.into_split();
        let uplink_budget = Arc::new(MuxByteBudget::new(MUX_MAX_UPLINK_QUEUED_BYTES));
        let downlink_budget = Arc::new(MuxByteBudget::new(MUX_MAX_DOWNLINK_QUEUED_BYTES));
        let (down_tx, mut down_rx) = mpsc::channel::<MuxDownFrame>(MUX_DOWN_CHAN_CAP);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(MUX_LOCAL_CTRL_CAP);
        let (ku_tx, mut ku_rx) = mpsc::channel::<()>(MAX_KEY_UPDATES);
        let idle = Arc::new(IdleTracker::new());
        idle.touch();
        let idle_mode = Arc::new(AtomicU8::new(RELAY_IDLE_ACTIVE));
        let idle_notify = Arc::new(Notify::new());
        let relay_cancel = stop.child_token();

        let mux_reader = {
            let idle = Arc::clone(&idle);
            let idle_mode = Arc::clone(&idle_mode);
            let idle_notify = Arc::clone(&idle_notify);
            let cancel = relay_cancel.clone();
            let uplink_budget = Arc::clone(&uplink_budget);
            let downlink_budget = Arc::clone(&downlink_budget);
            async move {
                let mut local_ctrl: VecDeque<Vec<u8>> = VecDeque::new();
                let mut subs: HashMap<u16, MuxSubHandle> = HashMap::new();
                let mut uplink_eof = false;

                loop {
                    // Reap finished sub-sessions before checking MUX_MAX_SUBS on new frames.
                    subs.retain(|_, s| !s.task.is_finished());

                    // Parse complete Mux.Cool frames from `acc` without ever blocking on sub-session channels.
                    // Coalesce consecutive TCP uplink payloads per `sub_id` into <= 16 KiB chunks so a burst
                    // of small frames in a single TLS record never overflows the per-sub channel.
                    let mut parse_err = false;
                    let mut pending_tcp_data: HashMap<u16, Vec<Vec<u8>>> = HashMap::new();
                    let mut pending_tcp_end: HashSet<u16> = HashSet::new();
                    let mut paused_for_ctrl = false;

                    let push_tcp_coalesced =
                        |map: &mut HashMap<u16, Vec<Vec<u8>>>, sid: u16, data: Vec<u8>| {
                            let chunks = map.entry(sid).or_default();
                            if data.len() <= MUX_TCP_COALESCE_SIZE
                                && chunks
                                    .last()
                                    .is_none_or(|last| last.len() >= MUX_TCP_COALESCE_SIZE)
                            {
                                chunks.push(data);
                            } else {
                                let mut rem = data.as_slice();
                                if let Some(last) = chunks.last_mut()
                                    && last.len() < MUX_TCP_COALESCE_SIZE
                                {
                                    let take = (MUX_TCP_COALESCE_SIZE - last.len()).min(rem.len());
                                    last.extend_from_slice(&rem[..take]);
                                    rem = &rem[take..];
                                }
                                while !rem.is_empty() {
                                    let take = MUX_TCP_COALESCE_SIZE.min(rem.len());
                                    chunks.push(rem[..take].to_vec());
                                    rem = &rem[take..];
                                }
                            }
                        };

                    while let Some(res) = try_pop_mux_frame(&mut acc) {
                        let Ok(frame) = res else {
                            parse_err = true;
                            break;
                        };
                        idle.touch();
                        match frame.status {
                            MUX_STATUS_KEEPALIVE => {}
                            MUX_STATUS_NEW => {
                                let Some((net, target)) = frame.target else {
                                    local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                    if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                        paused_for_ctrl = true;
                                        break;
                                    }
                                    continue;
                                };
                                let is_udp = net == MUX_NET_UDP;
                                if subs.len() >= MUX_MAX_SUBS
                                    || subs
                                        .get(&frame.sub_id)
                                        .is_some_and(|s| s.task.is_finished())
                                    || (is_udp
                                        && subs.values().filter(|s| s.is_udp).count()
                                            >= MUX_MAX_UDP_SUBS)
                                {
                                    subs.retain(|sid, s| {
                                        let alive = !s.task.is_finished();
                                        if !alive {
                                            pending_tcp_data.remove(sid);
                                            pending_tcp_end.remove(sid);
                                        }
                                        alive
                                    });
                                }
                                let (acl, skip_dns_acl, sub_resolve_opts, reject_udp_443) = {
                                    let r = self.config.read().unwrap_or_else(|e| e.into_inner());
                                    (
                                        r.acl,
                                        r.skip_dns_acl,
                                        r.resolve_opts.clone(),
                                        r.reject_udp_443,
                                    )
                                };
                                let udp_count = subs.values().filter(|s| s.is_udp).count();
                                if subs.contains_key(&frame.sub_id)
                                    || subs.len() >= MUX_MAX_SUBS
                                    || (is_udp && udp_count >= MUX_MAX_UDP_SUBS)
                                    || (is_udp && reject_udp_443 && target.port() == 443)
                                {
                                    local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                    if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                        paused_for_ctrl = true;
                                        break;
                                    }
                                    continue;
                                }
                                let initial_udp_msg = if is_udp {
                                    if let Some(data) = frame.data.as_ref()
                                        && !data.is_empty()
                                    {
                                        let Some(permit) = uplink_budget.try_acquire(data.len())
                                        else {
                                            local_ctrl
                                                .push_back(encode_mux_end(frame.sub_id, true));
                                            if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                                paused_for_ctrl = true;
                                                break;
                                            }
                                            continue;
                                        };
                                        Some((data.clone(), permit))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                                pending_tcp_data.remove(&frame.sub_id);
                                pending_tcp_end.remove(&frame.sub_id);
                                let (sub_tx, sub_rx) = mpsc::channel::<MuxSubMsg>(MUX_SUB_CHAN_CAP);
                                let sub_cancel = cancel.child_token();
                                let outbound = Arc::clone(&self.outbound);
                                let dtx = down_tx.clone();
                                let dbudget = Arc::clone(&downlink_budget);
                                let sid = frame.sub_id;
                                let sub_stop = sub_cancel.clone();
                                let initial_sniff_data = if !is_udp {
                                    frame
                                        .data
                                        .as_ref()
                                        .filter(|d| !d.is_empty())
                                        .map(|d| d[..d.len().min(MUX_MAX_SNIFF_BYTES)].to_vec())
                                } else {
                                    None
                                };
                                if let Some((data, permit)) = initial_udp_msg {
                                    let dlen = data.len() as u64;
                                    if sub_tx
                                        .try_send(MuxSubMsg {
                                            data,
                                            target_override: None,
                                            _permit: permit,
                                        })
                                        .is_ok()
                                    {
                                        lease.record_activity(dlen, 0);
                                    }
                                } else if !is_udp
                                    && let Some(data) = frame.data
                                    && !data.is_empty()
                                {
                                    push_tcp_coalesced(&mut pending_tcp_data, sid, data);
                                }
                                let handle = tokio::spawn(async move {
                                    run_mux_subsession(
                                        sid,
                                        is_udp,
                                        target,
                                        initial_sniff_data,
                                        acl,
                                        skip_dns_acl,
                                        sub_resolve_opts,
                                        reject_udp_443,
                                        outbound,
                                        sub_rx,
                                        dtx,
                                        dbudget,
                                        sub_stop,
                                    )
                                    .await;
                                });
                                subs.insert(
                                    frame.sub_id,
                                    MuxSubHandle {
                                        tx: Some(sub_tx),
                                        cancel: sub_cancel,
                                        task: handle,
                                        is_udp,
                                        half_closed: false,
                                    },
                                );
                            }
                            MUX_STATUS_KEEP => {
                                if let Some(data) = frame.data
                                    && !data.is_empty()
                                {
                                    let mut overflowed = false;
                                    if let Some(sub) = subs.get(&frame.sub_id)
                                        && !sub.half_closed
                                        && let Some(ref tx) = sub.tx
                                    {
                                        if sub.is_udp {
                                            let reject_udp_443 = self
                                                .config
                                                .read()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .reject_udp_443;
                                            let target_override = if frame.has_meta_target {
                                                match frame.target {
                                                    Some((MUX_NET_UDP, dst))
                                                        if !(reject_udp_443
                                                            && dst.port() == 443) =>
                                                    {
                                                        Some(dst)
                                                    }
                                                    _ => continue,
                                                }
                                            } else {
                                                None
                                            };
                                            if let Some(permit) =
                                                uplink_budget.try_acquire(data.len())
                                            {
                                                let dlen = data.len() as u64;
                                                match tx.try_send(MuxSubMsg {
                                                    data,
                                                    target_override,
                                                    _permit: permit,
                                                }) {
                                                    Ok(()) => lease.record_activity(dlen, 0),
                                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                                        overflowed = true;
                                                    }
                                                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                                                }
                                            } else {
                                                overflowed = true;
                                            }
                                        } else {
                                            push_tcp_coalesced(
                                                &mut pending_tcp_data,
                                                frame.sub_id,
                                                data,
                                            );
                                        }
                                    }
                                    if overflowed && let Some(sub) = subs.remove(&frame.sub_id) {
                                        sub.cancel.cancel();
                                        sub.task.abort();
                                        local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                        if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                            paused_for_ctrl = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            MUX_STATUS_END => {
                                if (frame.option & MUX_OPT_ERROR) != 0 {
                                    pending_tcp_data.remove(&frame.sub_id);
                                    pending_tcp_end.remove(&frame.sub_id);
                                    if let Some(sub) = subs.remove(&frame.sub_id) {
                                        sub.cancel.cancel();
                                        sub.task.abort();
                                    }
                                } else if let Some(sub) = subs.get_mut(&frame.sub_id) {
                                    let mut overflowed = false;
                                    if !sub.half_closed
                                        && let Some(ref tx) = sub.tx
                                        && let Some(data) = frame.data
                                        && !data.is_empty()
                                    {
                                        if sub.is_udp {
                                            if let Some(permit) =
                                                uplink_budget.try_acquire(data.len())
                                            {
                                                let dlen = data.len() as u64;
                                                match tx.try_send(MuxSubMsg {
                                                    data,
                                                    target_override: None,
                                                    _permit: permit,
                                                }) {
                                                    Ok(()) => lease.record_activity(dlen, 0),
                                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                                        overflowed = true;
                                                    }
                                                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                                                }
                                            } else {
                                                overflowed = true;
                                            }
                                        } else {
                                            push_tcp_coalesced(
                                                &mut pending_tcp_data,
                                                frame.sub_id,
                                                data,
                                            );
                                        }
                                    }
                                    sub.half_closed = true;
                                    if sub.is_udp {
                                        // Drop tx immediately for UDP clean half-close (data already sent above).
                                        sub.tx = None;
                                    } else {
                                        // Defer dropping `sub.tx` until coalesced TCP chunks flush below.
                                        pending_tcp_end.insert(frame.sub_id);
                                    }
                                    if overflowed && let Some(sub) = subs.remove(&frame.sub_id) {
                                        pending_tcp_end.remove(&frame.sub_id);
                                        sub.cancel.cancel();
                                        sub.task.abort();
                                        local_ctrl.push_back(encode_mux_end(frame.sub_id, true));
                                        if local_ctrl.len() >= MUX_LOCAL_CTRL_CAP {
                                            paused_for_ctrl = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            _ => {
                                parse_err = true;
                                break;
                            }
                        }
                    }

                    // Flush coalesced TCP uplink chunks into sub-session channels under `uplink_budget`.
                    for (sid, chunks) in pending_tcp_data {
                        let mut overflowed = false;
                        if let Some(sub) = subs.get(&sid)
                            && !sub.is_udp
                            && let Some(ref tx) = sub.tx
                        {
                            for chunk in chunks {
                                let Some(permit) = uplink_budget.try_acquire(chunk.len()) else {
                                    overflowed = true;
                                    break;
                                };
                                let dlen = chunk.len() as u64;
                                match tx.try_send(MuxSubMsg {
                                    data: chunk,
                                    target_override: None,
                                    _permit: permit,
                                }) {
                                    Ok(()) => lease.record_activity(dlen, 0),
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        overflowed = true;
                                        break;
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            }
                        }
                        if overflowed && let Some(sub) = subs.remove(&sid) {
                            pending_tcp_end.remove(&sid);
                            sub.cancel.cancel();
                            sub.task.abort();
                            local_ctrl.push_back(encode_mux_end(sid, true));
                        }
                    }
                    for sid in pending_tcp_end {
                        if let Some(sub) = subs.get_mut(&sid)
                            && sub.half_closed
                            && !sub.is_udp
                        {
                            sub.tx = None;
                        }
                    }

                    // Forward locally generated `MUX_STATUS_END` frames to the concurrent writer task
                    // via the prioritized `ctrl_tx` channel so they are never dropped when `down_tx` is full.
                    let mut write_failed = false;
                    while let Some(pkt) = local_ctrl.pop_front() {
                        idle.touch();
                        let sent = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => false,
                            r = timeout(RELAY_WRITE_TIMEOUT, ctrl_tx.send(pkt)) => matches!(r, Ok(Ok(()))),
                        };
                        if !sent {
                            write_failed = true;
                            break;
                        }
                    }
                    if write_failed || parse_err {
                        cancel.cancel();
                        break;
                    }
                    if paused_for_ctrl {
                        continue;
                    }
                    if uplink_eof {
                        // Defer uplink half-close until AFTER any buffered bytes (including
                        // `< 21`-byte `VisionState::flush_eof_pre` frames) have been dispatched.
                        for sub in subs.values_mut() {
                            sub.tx = None;
                        }
                        break;
                    }

                    let c_res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        r = tls_rd.read_event() => r,
                    };
                    match c_res {
                        Ok(TlsReadEvent::Eof) => {
                            if let Some(ref mut v) = vision_rx {
                                let _ = v.flush_eof_pre(&mut acc);
                            }
                            uplink_eof = true;
                            idle.touch();
                        }
                        Ok(TlsReadEvent::KeyUpdateRequested) => {
                            idle.touch();
                            if matches!(ku_tx.try_send(()), Err(mpsc::error::TrySendError::Full(_)))
                            {
                                cancel.cancel();
                                break;
                            }
                        }
                        Ok(TlsReadEvent::Data(chunk)) => {
                            if let Some(ref mut v) = vision_rx {
                                let mut unwrapped = Vec::with_capacity(chunk.len());
                                if v.unwrap_into(&chunk, &mut unwrapped).is_err() {
                                    cancel.cancel();
                                    break;
                                }
                                if acc.len().saturating_add(unwrapped.len()) > 256 * 1024 {
                                    cancel.cancel();
                                    break;
                                }
                                acc.extend_from_slice(&unwrapped);
                            } else {
                                if acc.len().saturating_add(chunk.len()) > 256 * 1024 {
                                    cancel.cancel();
                                    break;
                                }
                                acc.extend_from_slice(&chunk);
                            }
                            idle.touch();
                        }
                        Err(_) => {
                            cancel.cancel();
                            break;
                        }
                    }
                }

                // Release reader's channel clones so `mux_writer` terminates once all subs finish.
                drop(down_tx);
                drop(ctrl_tx);
                drop(ku_tx);

                if uplink_eof && !cancel.is_cancelled() {
                    subs.retain(|_, s| !s.task.is_finished());
                    if !subs.is_empty() {
                        let has_tcp_sub = subs.values().any(|s| !s.is_udp);
                        idle_mode.store(
                            if has_tcp_sub {
                                RELAY_IDLE_HALF_CLOSED
                            } else {
                                RELAY_IDLE_UDP_GRACE
                            },
                            Ordering::Release,
                        );
                        idle_notify.notify_waiters();
                        for sub in subs.values_mut() {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => break,
                                _ = &mut sub.task => {}
                            }
                        }
                    }
                }

                for (_, sub) in subs {
                    sub.cancel.cancel();
                    sub.task.abort();
                }
            }
        };

        let mux_writer = {
            let idle = Arc::clone(&idle);
            let cancel = relay_cancel.clone();
            let stop_close = stop.clone();
            async move {
                let mut resp_hdr_sent = false;
                let mut ku_closed = false;
                let mut ctrl_closed = false;
                let mut down_closed = false;
                let mut write_broken = false;

                while !(ctrl_closed && down_closed) {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = ku_rx.recv(), if !ku_closed => match res {
                            Some(()) => {
                                idle.touch();
                                if tls_wr.send_key_update_reply(&cancel).await.is_err() {
                                    write_broken = true;
                                    cancel.cancel();
                                    break;
                                }
                            }
                            None => ku_closed = true,
                        },
                        res = ctrl_rx.recv(), if !ctrl_closed => match res {
                            Some(pkt) => {
                                idle.touch();
                                if !write_mux_down_frame(
                                    &mut tls_wr,
                                    &mut vision_tx,
                                    &mut resp_hdr_sent,
                                    &pkt,
                                    &cancel,
                                )
                                .await
                                {
                                    write_broken = true;
                                    cancel.cancel();
                                    break;
                                }
                                lease.record_activity(0, pkt.len() as u64);
                            }
                            None => ctrl_closed = true,
                        },
                        res = down_rx.recv(), if !down_closed => match res {
                            Some(frame) => {
                                idle.touch();
                                let n = frame.data.len() as u64;
                                if !write_mux_down_frame(
                                    &mut tls_wr,
                                    &mut vision_tx,
                                    &mut resp_hdr_sent,
                                    &frame.data,
                                    &cancel,
                                )
                                .await
                                {
                                    write_broken = true;
                                    cancel.cancel();
                                    break;
                                }
                                drop(frame);
                                lease.record_activity(0, n);
                            }
                            None => down_closed = true,
                        },
                    }
                }

                if !write_broken {
                    if !resp_hdr_sent && !stop_close.is_cancelled() {
                        let _ = cancel_or_timeout(
                            CLOSE_NOTIFY_TIMEOUT,
                            &stop_close,
                            tls_wr.write_app_data(&[0x00, 0x00]),
                        )
                        .await;
                    }
                    tls_wr.send_close_notify(&stop_close).await;
                }
            }
        };

        let watchdog_stop = relay_cancel.child_token();
        let watchdog = async {
            wait_relay_idle(&idle, &idle_mode, &idle_notify, &watchdog_stop).await;
            if !watchdog_stop.is_cancelled() {
                relay_cancel.cancel();
            }
        };
        let relay = async {
            tokio::join!(mux_reader, mux_writer);
            watchdog_stop.cancel();
        };
        tokio::join!(relay, watchdog);
        Ok(())
    }
}

const RELAY_IDLE_ACTIVE: u8 = 0;
const RELAY_IDLE_HALF_CLOSED: u8 = 1;
const RELAY_IDLE_UDP_GRACE: u8 = 2;

fn relay_idle_limit(mode: u8) -> Duration {
    match mode {
        RELAY_IDLE_HALF_CLOSED => HALF_CLOSE_IDLE_TIMEOUT,
        RELAY_IDLE_UDP_GRACE => UDP_HALF_CLOSE_GRACE,
        _ => TCP_RELAY_IDLE_TIMEOUT,
    }
}

async fn wait_relay_idle(
    idle: &IdleTracker,
    mode: &AtomicU8,
    notify: &Notify,
    cancel: &CancellationToken,
) {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let limit = relay_idle_limit(mode.load(Ordering::Acquire));
        let Some(rem) = idle.remaining(limit) else {
            return;
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = &mut notified => continue,
            _ = tokio::time::sleep(rem) => {
                let limit_now = relay_idle_limit(mode.load(Ordering::Acquire));
                if idle.remaining(limit_now).is_none() {
                    return;
                }
            }
        }
    }
}

/// Shared per-Mux-connection byte budget with RAII permits (`MuxBudgetPermit`) that automatically
/// release queued bytes on consumption, channel rejection, or sub-session task abort.
struct MuxByteBudget {
    used: AtomicUsize,
    limit: usize,
    notify: Notify,
}

struct MuxBudgetPermit {
    budget: Arc<MuxByteBudget>,
    bytes: usize,
}

impl Drop for MuxBudgetPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
            self.budget.notify.notify_waiters();
        }
    }
}

impl MuxByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
            notify: Notify::new(),
        }
    }

    #[cfg(test)]
    fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<MuxBudgetPermit> {
        if bytes == 0 {
            return Some(MuxBudgetPermit {
                budget: Arc::clone(self),
                bytes: 0,
            });
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(MuxBudgetPermit {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    async fn acquire_until(
        self: &Arc<Self>,
        bytes: usize,
        deadline: TokioInstant,
        stop: &CancellationToken,
    ) -> Option<MuxBudgetPermit> {
        if bytes > self.limit {
            return None;
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire(bytes) {
                return Some(permit);
            }
            tokio::select! {
                biased;
                _ = stop.cancelled() => return None,
                r = timeout_at(deadline, &mut notified) => {
                    if r.is_err() {
                        return None;
                    }
                }
            }
        }
    }
}

struct MuxDownFrame {
    data: Vec<u8>,
    _permit: Option<MuxBudgetPermit>,
}

async fn write_mux_down_frame(
    tls: &mut Tls13ServerWriteHalf,
    vision: &mut Option<VisionState>,
    resp_hdr_sent: &mut bool,
    pkt: &[u8],
    stop: &CancellationToken,
) -> bool {
    let mut out = Vec::with_capacity(pkt.len() + 64);
    if !*resp_hdr_sent {
        out.extend_from_slice(&[0x00, 0x00]);
        *resp_hdr_sent = true;
    }
    if let Some(v) = vision.as_mut() {
        let mut wrapped = Vec::with_capacity(pkt.len() + 32);
        if v.wrap(pkt, false, &mut wrapped) {
            out.extend_from_slice(&wrapped);
        } else {
            out.extend_from_slice(pkt);
        }
    } else {
        out.extend_from_slice(pkt);
    }
    matches!(
        cancel_or_timeout(RELAY_WRITE_TIMEOUT, stop, tls.write_app_data(&out)).await,
        Some(Ok(()))
    )
}

struct MuxSubMsg {
    data: Vec<u8>,
    target_override: Option<TargetAddr>,
    _permit: MuxBudgetPermit,
}

struct MuxSubHandle {
    tx: Option<mpsc::Sender<MuxSubMsg>>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    is_udp: bool,
    half_closed: bool,
}

struct MuxFrame {
    sub_id: u16,
    status: u8,
    option: u8,
    has_meta_target: bool,
    target: Option<(u8, TargetAddr)>,
    data: Option<Vec<u8>>,
}

fn try_pop_mux_frame(acc: &mut Vec<u8>) -> Option<Result<MuxFrame, ()>> {
    if acc.len() < 2 {
        return None;
    }
    let meta_len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
    if !(4..=MUX_META_MAX).contains(&meta_len) {
        return Some(Err(()));
    }
    if acc.len() < 2 + meta_len {
        return None;
    }
    let sub_id = u16::from_be_bytes([acc[2], acc[3]]);
    let status = acc[4];
    let option = acc[5];
    let has_data = (option & MUX_OPT_DATA) != 0;

    let mut total_len = 2 + meta_len;
    let data_len = if has_data {
        if acc.len() < total_len + 2 {
            return None;
        }
        let dlen = u16::from_be_bytes([acc[total_len], acc[total_len + 1]]) as usize;
        if acc.len() < total_len + 2 + dlen {
            return None;
        }
        total_len += 2 + dlen;
        Some(dlen)
    } else {
        None
    };

    let has_meta_target = meta_len > 4;
    let target = if (status == MUX_STATUS_NEW || status == MUX_STATUS_KEEP) && has_meta_target {
        parse_mux_target(&acc[6..2 + meta_len])
    } else {
        None
    };

    let data = data_len.map(|dlen| {
        let start = 2 + meta_len + 2;
        acc[start..start + dlen].to_vec()
    });
    acc.drain(..total_len);
    Some(Ok(MuxFrame {
        sub_id,
        status,
        option,
        has_meta_target,
        target,
        data,
    }))
}

fn parse_mux_target(meta: &[u8]) -> Option<(u8, TargetAddr)> {
    if meta.len() < 4 {
        return None;
    }
    let net = meta[0];
    if net != MUX_NET_TCP && net != MUX_NET_UDP {
        return None;
    }
    let port = u16::from_be_bytes([meta[1], meta[2]]);
    if port == 0 {
        return None;
    }
    let atyp = meta[3];
    let pos = 4;
    let target = match atyp {
        VLESS_ADDR_IPV4 => {
            if meta.len() < pos + 4 {
                return None;
            }
            let ip = Ipv4Addr::new(meta[pos], meta[pos + 1], meta[pos + 2], meta[pos + 3]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        VLESS_ADDR_DOMAIN => {
            if meta.len() < pos + 1 {
                return None;
            }
            let dlen = meta[pos] as usize;
            if dlen == 0 || meta.len() < pos + 1 + dlen {
                return None;
            }
            let host = std::str::from_utf8(&meta[pos + 1..pos + 1 + dlen]).ok()?;
            if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return None;
            }
            TargetAddr::from_host_port(host, port)
        }
        VLESS_ADDR_IPV6 => {
            if meta.len() < pos + 16 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&meta[pos..pos + 16]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => return None,
    };
    // Optional trailing 8-byte XUDP GlobalID is intentionally accepted and ignored.
    Some((net, target))
}

fn encode_mux_end(sub_id: u16, is_error: bool) -> Vec<u8> {
    vec![
        0x00,
        0x04,
        (sub_id >> 8) as u8,
        (sub_id & 0xff) as u8,
        MUX_STATUS_END,
        if is_error { MUX_OPT_ERROR } else { 0x00 },
    ]
}

fn encode_mux_keep_tcp(sub_id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + data.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&sub_id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn encode_mux_keep_udp(sub_id: u16, target: &TargetAddr, data: &[u8]) -> Vec<u8> {
    let mut addr_meta = Vec::with_capacity(32);
    addr_meta.push(MUX_NET_UDP);
    addr_meta.extend_from_slice(&target.port().to_be_bytes());
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            addr_meta.push(VLESS_ADDR_IPV4);
            addr_meta.extend_from_slice(&v4.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            addr_meta.push(VLESS_ADDR_IPV6);
            addr_meta.extend_from_slice(&v6.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            addr_meta.push(VLESS_ADDR_DOMAIN);
            let b = host.as_bytes();
            let n = b.len().min(255);
            addr_meta.push(n as u8);
            addr_meta.extend_from_slice(&b[..n]);
        }
    }
    let meta_len = (4 + addr_meta.len()) as u16;
    let mut out = Vec::with_capacity(2 + meta_len as usize + 2 + data.len());
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&sub_id.to_be_bytes());
    out.push(MUX_STATUS_KEEP);
    out.push(MUX_OPT_DATA);
    out.extend_from_slice(&addr_meta);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

async fn send_mux_down_data(
    down_tx: &mpsc::Sender<MuxDownFrame>,
    down_budget: &Arc<MuxByteBudget>,
    data: Vec<u8>,
    stop: &CancellationToken,
) -> bool {
    let deadline = TokioInstant::now() + RELAY_WRITE_TIMEOUT;
    let Some(permit) = down_budget.acquire_until(data.len(), deadline, stop).await else {
        return false;
    };
    let frame = MuxDownFrame {
        data,
        _permit: Some(permit),
    };
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        res = timeout_at(deadline, down_tx.send(frame)) => matches!(res, Ok(Ok(()))),
    }
}

async fn send_mux_down_ctrl(
    down_tx: &mpsc::Sender<MuxDownFrame>,
    data: Vec<u8>,
    stop: &CancellationToken,
) -> bool {
    let frame = MuxDownFrame {
        data,
        _permit: None,
    };
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        res = timeout(RELAY_WRITE_TIMEOUT, down_tx.send(frame)) => matches!(res, Ok(Ok(()))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mux_subsession(
    sub_id: u16,
    is_udp: bool,
    target: TargetAddr,
    initial_tcp_payload: Option<Vec<u8>>,
    acl: DestinationAcl,
    skip_dns_acl: bool,
    resolve_opts: TargetResolveOptions,
    reject_udp_443: bool,
    outbound: Arc<dyn Outbound>,
    mut rx: mpsc::Receiver<MuxSubMsg>,
    down_tx: mpsc::Sender<MuxDownFrame>,
    down_budget: Arc<MuxByteBudget>,
    stop: CancellationToken,
) {
    let mut deferred_tcp_msg: Option<MuxSubMsg> = None;
    let mut deferred_up_closed = false;
    if !is_udp
        && initial_tcp_payload.is_none()
        && crate::util::should_defer_dial_for_sniff(&target, &resolve_opts)
    {
        let sniff_res = tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            r = timeout(crate::util::SNIFF_DEFER_TIMEOUT, rx.recv()) => r,
        };
        match sniff_res {
            Ok(Some(msg)) => deferred_tcp_msg = Some(msg),
            Ok(None) => deferred_up_closed = true,
            Err(_) => {}
        }
    }
    let deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
    let sniff_slice = (!is_udp)
        .then_some(
            initial_tcp_payload
                .as_deref()
                .or_else(|| deferred_tcp_msg.as_ref().map(|m| m.data.as_slice())),
        )
        .flatten();
    let targets = match tokio::select! {
        biased;
        _ = stop.cancelled() => return,
        r = timeout_at(
            deadline,
            resolve_and_check_targets_with_options(
                &target,
                sniff_slice,
                acl,
                skip_dns_acl,
                &resolve_opts,
            ),
        ) => r,
    } {
        Ok(Ok(t)) => t,
        _ => {
            let _ = send_mux_down_ctrl(&down_tx, encode_mux_end(sub_id, true), &stop).await;
            return;
        }
    };
    drop(initial_tcp_payload);

    if is_udp {
        const MAX_UDP_OVERRIDE_CACHE: usize = 64;
        // Pin multiplexing capability around `dial_udp_targets` (TOCTOU-safe for dynamic outbounds).
        let can_mux_before = outbound.udp_multiplexes_targets();
        let Some((pkt_stream, resolved)) =
            dial_udp_targets(outbound.as_ref(), &targets, deadline, &stop).await
        else {
            let _ = send_mux_down_ctrl(&down_tx, encode_mux_end(sub_id, true), &stop).await;
            return;
        };
        let can_multiplex_targets = can_mux_before && outbound.udp_multiplexes_targets();
        let mut buf = vec![0u8; 65_535];
        let mut up_closed = false;
        let mut down_failed = false;
        let mut multi_target = false;
        let mut override_cache: HashMap<TargetAddr, TargetAddr> = HashMap::new();
        let mut dns_reply_orig: std::collections::VecDeque<(u16, TargetAddr)> =
            std::collections::VecDeque::new();
        let mut last_dns_orig: Option<TargetAddr> = None;
        let resolved_is_v6 = matches!(resolved, TargetAddr::Ip(SocketAddr::V6(_)));
        let idle = IdleTracker::new();
        idle.touch();
        loop {
            if stop.is_cancelled() {
                break;
            }
            let timeout_dur = if up_closed {
                UDP_HALF_CLOSE_GRACE
            } else {
                UDP_IDLE_TIMEOUT
            };
            let Some(rem) = idle.remaining(timeout_dur) else {
                break;
            };
            tokio::select! {
                _ = stop.cancelled() => break,
                _ = tokio::time::sleep(rem) => break,
                maybe_pkt = rx.recv(), if !up_closed => match maybe_pkt {
                    Some(msg) => {
                        idle.touch();
                        let (send_dst, is_override, orig_for_dns) = if let Some(ov_dst) =
                            msg.target_override
                            && ov_dst != target
                        {
                            if !can_multiplex_targets
                                || (reject_udp_443 && ov_dst.port() == 443)
                            {
                                continue;
                            }
                            if let Some(cached) = override_cache.get(&ov_dst) {
                                (cached.clone(), true, ov_dst)
                            } else {
                                let ov_deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
                                let resolved_list = match tokio::select! {
                                    biased;
                                    _ = stop.cancelled() => break,
                                    r = timeout_at(
                                        ov_deadline,
                                        resolve_and_check_targets_with_options(
                                            &ov_dst,
                                            None,
                                            acl,
                                            skip_dns_acl,
                                            &resolve_opts,
                                        ),
                                    ) => r,
                                } {
                                    Ok(Ok(list)) if !list.is_empty() => list,
                                    _ => continue,
                                };
                                let chosen = resolved_list
                                    .iter()
                                    .find(|t| match t {
                                        TargetAddr::Ip(SocketAddr::V6(_)) => resolved_is_v6,
                                        TargetAddr::Ip(SocketAddr::V4(_)) => !resolved_is_v6,
                                        TargetAddr::Domain(_, _) => true,
                                    })
                                    .cloned()
                                    .unwrap_or_else(|| resolved_list[0].clone());
                                if override_cache.len() >= MAX_UDP_OVERRIDE_CACHE {
                                    override_cache.clear();
                                }
                                override_cache.insert(ov_dst.clone(), chosen.clone());
                                (chosen, true, ov_dst)
                            }
                        } else {
                            (resolved.clone(), false, target.clone())
                        };
                        if let Some(dns_sa) = resolve_opts.dns_forward_port53
                            && send_dst == TargetAddr::Ip(dns_sa)
                            && orig_for_dns != send_dst
                        {
                            if msg.data.len() >= 2 {
                                let txid = u16::from_be_bytes([msg.data[0], msg.data[1]]);
                                if dns_reply_orig.len() >= 32 {
                                    dns_reply_orig.pop_front();
                                }
                                dns_reply_orig.push_back((txid, orig_for_dns.clone()));
                            }
                            last_dns_orig = Some(orig_for_dns);
                        }
                        match cancel_or_timeout(
                            RELAY_WRITE_TIMEOUT,
                            &stop,
                            pkt_stream.send_to(&msg.data, &send_dst),
                        )
                        .await
                        {
                            Some(Ok(_)) => {
                                if is_override {
                                    multi_target = true;
                                }
                            }
                            Some(Err(e))
                                if is_override
                                    && matches!(
                                        e.kind(),
                                        io::ErrorKind::AddrNotAvailable
                                            | io::ErrorKind::InvalidInput
                                            | io::ErrorKind::NetworkUnreachable
                                            | io::ErrorKind::HostUnreachable
                                            | io::ErrorKind::PermissionDenied
                                    ) =>
                            {
                                // Drop only the incompatible/unroutable override datagram so one
                                // bad target (e.g. IPv6 on an IPv4-only host) never tears down the
                                // shared multiplexed XUDP sub-session.
                                continue;
                            }
                            _ => break,
                        }
                    }
                    None => {
                        up_closed = true;
                        idle.touch();
                    }
                },
                r = pkt_stream.recv_from(&mut buf) => match r {
                    Ok((n, src)) if n > 0 && n <= u16::MAX as usize => {
                        idle.touch();
                        let translated_src = if multi_target
                            && resolve_opts.dns_forward_port53.map(TargetAddr::Ip).as_ref()
                                == Some(&src)
                        {
                            let by_txid = if n >= 2 {
                                let txid = u16::from_be_bytes([buf[0], buf[1]]);
                                dns_reply_orig
                                    .iter()
                                    .rposition(|(id, _)| *id == txid)
                                    .and_then(|idx| dns_reply_orig.remove(idx))
                                    .map(|(_, orig)| orig)
                            } else {
                                None
                            };
                            by_txid.or_else(|| last_dns_orig.clone())
                        } else {
                            None
                        };
                        let reply_target = if multi_target {
                            translated_src.as_ref().unwrap_or(&src)
                        } else {
                            &target
                        };
                        let frame = encode_mux_keep_udp(sub_id, reply_target, &buf[..n]);
                        if !send_mux_down_data(&down_tx, &down_budget, frame, &stop).await {
                            down_failed = true;
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        if down_failed {
            let _ = down_tx.try_send(MuxDownFrame {
                data: encode_mux_end(sub_id, true),
                _permit: None,
            });
        } else {
            let _ = send_mux_down_ctrl(&down_tx, encode_mux_end(sub_id, false), &stop).await;
        }
        return;
    }

    drop(resolve_opts);
    let Some(upstream) = dial_tcp_targets(outbound.as_ref(), &targets, deadline, &stop).await
    else {
        let _ = send_mux_down_ctrl(&down_tx, encode_mux_end(sub_id, true), &stop).await;
        return;
    };
    let (mut rd, mut wr) = tokio::io::split(upstream);
    let idle = Arc::new(IdleTracker::new());
    idle.touch();
    let idle_mode = Arc::new(AtomicU8::new(if deferred_up_closed {
        RELAY_IDLE_HALF_CLOSED
    } else {
        RELAY_IDLE_ACTIVE
    }));
    let idle_notify = Arc::new(Notify::new());
    let sub_cancel = stop.child_token();
    let ended_err = Arc::new(AtomicBool::new(false));
    let down_failed = Arc::new(AtomicBool::new(false));

    if let Some(msg) = deferred_tcp_msg
        && !msg.data.is_empty()
        && !matches!(
            cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                wr.write_all(&msg.data).await?;
                wr.flush().await
            })
            .await,
            Some(Ok(()))
        )
    {
        let _ = send_mux_down_ctrl(&down_tx, encode_mux_end(sub_id, true), &stop).await;
        return;
    }
    if deferred_up_closed {
        let _ = cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &stop, wr.shutdown()).await;
    }

    let sub_c2u = {
        let idle = Arc::clone(&idle);
        let idle_mode = Arc::clone(&idle_mode);
        let idle_notify = Arc::clone(&idle_notify);
        let cancel = sub_cancel.clone();
        let ended_err = Arc::clone(&ended_err);
        async move {
            if deferred_up_closed {
                return;
            }
            loop {
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = rx.recv() => r,
                };
                match maybe_chunk {
                    Some(msg) => {
                        idle.touch();
                        if !matches!(
                            cancel_or_timeout(RELAY_WRITE_TIMEOUT, &cancel, async {
                                wr.write_all(&msg.data).await?;
                                wr.flush().await
                            })
                            .await,
                            Some(Ok(()))
                        ) {
                            ended_err.store(true, Ordering::Release);
                            cancel.cancel();
                            break;
                        }
                        drop(msg);
                    }
                    None => {
                        idle.touch();
                        let _ =
                            cancel_or_timeout(CLOSE_NOTIFY_TIMEOUT, &cancel, wr.shutdown()).await;
                        idle_mode.store(RELAY_IDLE_HALF_CLOSED, Ordering::Release);
                        idle_notify.notify_waiters();
                        break;
                    }
                }
            }
        }
    };

    let sub_u2c = {
        let idle = Arc::clone(&idle);
        let cancel = sub_cancel.clone();
        let down_tx = down_tx.clone();
        let down_budget = Arc::clone(&down_budget);
        let ended_err = Arc::clone(&ended_err);
        let down_failed = Arc::clone(&down_failed);
        async move {
            let mut buf = vec![0u8; MUX_DOWN_BUF];
            loop {
                let r = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    r = rd.read(&mut buf) => r,
                };
                match r {
                    Ok(0) => {
                        cancel.cancel();
                        break;
                    }
                    Ok(n) => {
                        idle.touch();
                        if !send_mux_down_data(
                            &down_tx,
                            &down_budget,
                            encode_mux_keep_tcp(sub_id, &buf[..n]),
                            &cancel,
                        )
                        .await
                        {
                            if !cancel.is_cancelled() {
                                down_failed.store(true, Ordering::Release);
                            }
                            ended_err.store(true, Ordering::Release);
                            cancel.cancel();
                            break;
                        }
                    }
                    Err(_) => {
                        ended_err.store(true, Ordering::Release);
                        cancel.cancel();
                        break;
                    }
                }
            }
        }
    };

    let watchdog_stop = sub_cancel.child_token();
    let watchdog = async {
        wait_relay_idle(&idle, &idle_mode, &idle_notify, &watchdog_stop).await;
        if !watchdog_stop.is_cancelled() {
            sub_cancel.cancel();
        }
    };
    let relay = async {
        tokio::join!(sub_c2u, sub_u2c);
        watchdog_stop.cancel();
    };
    tokio::join!(relay, watchdog);

    if down_failed.load(Ordering::Acquire) {
        let _ = down_tx.try_send(MuxDownFrame {
            data: encode_mux_end(sub_id, true),
            _permit: None,
        });
    } else {
        let _ = send_mux_down_ctrl(
            &down_tx,
            encode_mux_end(sub_id, ended_err.load(Ordering::Acquire)),
            &stop,
        )
        .await;
    }
}

fn client_specs(clients: &[VlessClientSpec]) -> Vec<ClientSpec> {
    clients
        .iter()
        .map(|c| ClientSpec {
            id: c.canonical_id(),
            max_ips: c.max_ips,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::DEFAULT_EVICT_COOLDOWN;
    use awgm_crypto::reality::{Fingerprint, RealityClientConfig, Tls13Stream};
    use awgm_proto::{BoxFuture, PacketStream};
    use tokio::net::UdpSocket;

    struct DirectTestOutbound;

    struct LocalUdpPacketStream(UdpSocket);

    impl PacketStream for LocalUdpPacketStream {
        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                let TargetAddr::Ip(sa) = target else {
                    let kind = match target {
                        TargetAddr::Domain(h, _) if h == "nxdomain.invalid" => {
                            io::ErrorKind::AddrNotAvailable
                        }
                        _ => io::ErrorKind::InvalidInput,
                    };
                    return Err(io::Error::new(kind, "test UDP outbound requires IP target"));
                };
                self.0.send_to(buf, sa).await
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(async move {
                let (n, sa) = self.0.recv_from(buf).await?;
                Ok((n, TargetAddr::Ip(sa)))
            })
        }
    }

    impl Outbound for DirectTestOutbound {
        fn tag(&self) -> &str {
            "test-direct"
        }

        fn kind(&self) -> &'static str {
            "direct"
        }

        fn supports_udp(&self) -> bool {
            true
        }

        fn udp_multiplexes_targets(&self) -> bool {
            true
        }

        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let s = match target {
                    TargetAddr::Ip(sa) => TcpStream::connect(sa).await?,
                    TargetAddr::Domain(h, p) => TcpStream::connect((h.as_str(), *p)).await?,
                };
                let _ = s.set_nodelay(true);
                Ok(Box::new(s) as ProxyStream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move {
                let u = UdpSocket::bind("127.0.0.1:0").await?;
                Ok(Box::new(LocalUdpPacketStream(u)) as Box<dyn PacketStream>)
            })
        }
    }

    /// Minimal TLS 1.3 cover `dest` mock server that echoes a valid ServerHello (X25519 or PQ)
    /// + CCS + split encrypted flight records, OR responds with a cover marker for non-TLS probes.
    async fn spawn_mock_tls13_dest(use_pq: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut first = [0u8; 5];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    if first[0] != TLS_REC_HANDSHAKE {
                        // Plaintext probe fallback check
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nCOVER-DEST")
                            .await;
                        let _ = s.flush().await;
                        return;
                    }
                    let rec_len = u16::from_be_bytes([first[3], first[4]]) as usize;
                    let mut ch_body = vec![0u8; rec_len];
                    if s.read_exact(&mut ch_body).await.is_err() {
                        return;
                    }
                    let sid = if ch_body.len() >= 71 && ch_body[38] == 32 {
                        &ch_body[39..71]
                    } else {
                        &[0u8; 32][..]
                    };

                    // Build valid TLS 1.3 ServerHello
                    let mut sh = Vec::new();
                    sh.push(0x02);
                    let len_pos = sh.len();
                    sh.extend_from_slice(&[0, 0, 0]);
                    sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
                    sh.extend_from_slice(&[0x42u8; 32]); // random (non-HRR)
                    sh.push(32);
                    sh.extend_from_slice(sid);
                    sh.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
                    sh.push(0x00); // compression

                    let mut exts = Vec::new();
                    // supported_versions = TLS 1.3
                    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                    // key_share
                    if use_pq {
                        let klen = (MLKEM768_CT_LEN + 32) as u16;
                        exts.extend_from_slice(&0x0033u16.to_be_bytes());
                        exts.extend_from_slice(&(klen + 4).to_be_bytes());
                        exts.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
                        exts.extend_from_slice(&klen.to_be_bytes());
                        exts.resize(exts.len() + klen as usize, 0x55);
                    } else {
                        exts.extend_from_slice(&0x0033u16.to_be_bytes());
                        exts.extend_from_slice(&36u16.to_be_bytes());
                        exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
                        exts.extend_from_slice(&32u16.to_be_bytes());
                        exts.extend_from_slice(&[0x55u8; 32]);
                    }
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);
                    let sh_body_len = sh.len() - 4;
                    sh[len_pos] = ((sh_body_len >> 16) & 0xff) as u8;
                    sh[len_pos + 1] = ((sh_body_len >> 8) & 0xff) as u8;
                    sh[len_pos + 2] = (sh_body_len & 0xff) as u8;

                    let mut wire = Vec::new();
                    wire.push(TLS_REC_HANDSHAKE);
                    wire.extend_from_slice(&[0x03, 0x03]);
                    wire.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                    wire.extend_from_slice(&sh);
                    // CCS
                    wire.extend_from_slice(&[TLS_REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    // Split encrypted records with realistic sizes (>= our cert/cv/fin sizes)
                    for plen in [32usize, 1200, 128, 64] {
                        wire.push(TLS_REC_APPDATA);
                        wire.extend_from_slice(&[0x03, 0x03]);
                        wire.extend_from_slice(&(plen as u16).to_be_bytes());
                        wire.resize(wire.len() + plen, 0xaa);
                    }
                    let _ = s.write_all(&wire).await;
                    let _ = s.flush().await;
                    // Keep open briefly for cover fallback assertions
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
            }
        });
        (addr, handle)
    }

    fn build_vless_tcp_req(uuid: Uuid, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut req = Vec::with_capacity(26 + payload.len());
        req.push(0x00);
        req.extend_from_slice(uuid.as_bytes());
        req.push(0x00); // addons_len = 0
        req.push(VLESS_CMD_TCP);
        req.extend_from_slice(&port.to_be_bytes());
        req.push(VLESS_ADDR_IPV4);
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(payload);
        req
    }

    #[tokio::test]
    async fn e2e_reality_vless_tcp_udp_mux_pq_fallback_and_guard() {
        let (dest_addr, dest_task) = spawn_mock_tls13_dest(true).await;

        // Echo TCP backend
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_lis.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // Echo UDP backend
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], from).await;
            }
        });

        let (priv_b64, pub_b64) = awgm_crypto::generate_reality_keypair();
        let priv_bytes = awgm_crypto::decode_reality_key(&priv_b64).unwrap();
        let pub_bytes = awgm_crypto::decode_reality_key(&pub_b64).unwrap();
        let short_id = parse_reality_short_id("0123456789abcdef").unwrap();
        let client_uuid = Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let cfg = RealityServerConfig {
            private_key: SecretKey32::new(priv_bytes),
            short_ids: vec![short_id],
            server_names: vec!["dest.test".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_secs: 300,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: false,
            reject_udp_443: true,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 2,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: 64,
        };
        let srv =
            RealityVlessServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();

        let srv_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(srv_lis, sd).await;
        });

        let cli_cfg = RealityClientConfig {
            server_name: "dest.test".to_string(),
            public_key: pub_bytes,
            short_id: short_id.to_vec(),
            fingerprint: Fingerprint::Chrome,
            alpn: vec![],
        };

        // 1. Authenticated PQ (X25519MLKEM768) REALITY -> VLESS TCP echo
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let req = build_vless_tcp_req(client_uuid, echo_port, b"HELLO-REALITY-PQ");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut resp = vec![0u8; 2 + 16];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp[..2], &[0x00, 0x00]);
            assert_eq!(&resp[2..], b"HELLO-REALITY-PQ");
        }

        // 2. Authenticated REALITY -> VLESS UDP echo
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(0x00);
            req.push(VLESS_CMD_UDP);
            req.extend_from_slice(&udp_port.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            req.extend_from_slice(&4u16.to_be_bytes());
            req.extend_from_slice(b"PING");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut resp = vec![0u8; 2 + 2 + 4];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp[..2], &[0x00, 0x00]);
            assert_eq!(&resp[2..4], &4u16.to_be_bytes());
            assert_eq!(&resp[4..], b"PING");
        }

        // 3. Authenticated REALITY -> VLESS Mux.Cool (TCP sub 1 + UDP sub 2)
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(0x00);
            req.push(VLESS_CMD_MUX);
            // Sub 1: TCP New + Data "MUX-TCP"
            req.extend_from_slice(&12u16.to_be_bytes()); // meta_len = 4 + 1 + 2 + 1 + 4
            req.extend_from_slice(&1u16.to_be_bytes());
            req.push(MUX_STATUS_NEW);
            req.push(MUX_OPT_DATA);
            req.push(MUX_NET_TCP);
            req.extend_from_slice(&echo_port.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            req.extend_from_slice(&7u16.to_be_bytes());
            req.extend_from_slice(b"MUX-TCP");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut hdr = [0u8; 2];
            tls.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x00, 0x00]);
            let mut mlen = [0u8; 2];
            tls.read_exact(&mut mlen).await.unwrap();
            let meta_len = u16::from_be_bytes(mlen) as usize;
            let mut meta = vec![0u8; meta_len];
            tls.read_exact(&mut meta).await.unwrap();
            assert_eq!(u16::from_be_bytes([meta[0], meta[1]]), 1);
            assert_eq!(meta[2], MUX_STATUS_KEEP);
            let mut dlen_b = [0u8; 2];
            tls.read_exact(&mut dlen_b).await.unwrap();
            let dlen = u16::from_be_bytes(dlen_b) as usize;
            let mut data = vec![0u8; dlen];
            tls.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"MUX-TCP");
        }

        // 4. Plaintext non-REALITY probe -> transparent cover fallback to `dest`
        {
            let mut raw = TcpStream::connect(srv_addr).await.unwrap();
            raw.write_all(b"GET / HTTP/1.1\r\nHost: dest.test\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let _ = timeout(Duration::from_secs(2), raw.read_to_end(&mut buf)).await;
            let text = String::from_utf8_lossy(&buf);
            assert!(
                text.contains("COVER-DEST"),
                "non-REALITY probe must see cover dest response, got: {text:?}"
            );
        }

        // 5. Wrong short_id -> fails REALITY auth (client rejects non-Ed25519 cover cert)
        {
            let bad_cfg = RealityClientConfig {
                short_id: vec![0xff; 8],
                ..cli_cfg.clone()
            };
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            assert!(Tls13Stream::connect_reality(tcp, &bad_cfg).await.is_err());
        }

        // Verify stats were recorded in unified ServerClientGuard
        let stats = guard.snapshot_stats();
        assert_eq!(stats.len(), 1);
        assert!(stats[0].up_bytes > 0);
        assert!(stats[0].down_bytes > 0);

        shutdown.cancel();
        dest_task.abort();
        echo_task.abort();
        udp_task.abort();
    }

    #[tokio::test]
    async fn e2e_reality_vision_toggle_acl_quic_and_reload() {
        let (dest_addr, dest_task) = spawn_mock_tls13_dest(false).await;

        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_lis.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (priv_b64, pub_b64) = awgm_crypto::generate_reality_keypair();
        let priv_bytes = awgm_crypto::decode_reality_key(&priv_b64).unwrap();
        let pub_bytes = awgm_crypto::decode_reality_key(&pub_b64).unwrap();
        let short_id = parse_reality_short_id("aabbccdd").unwrap();
        let client_uuid = Uuid::new_v4();

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        // Start with allow_private=false (blocks 127.0.0.1) and allow_vision=false.
        let base_cfg = RealityServerConfig {
            private_key: SecretKey32::new(priv_bytes),
            short_ids: vec![short_id],
            server_names: vec!["dest.test".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_secs: 300,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: false,
            reject_udp_443: true,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 4,
            }],
            acl: DestinationAcl {
                allow_private: false,
                allow_fakeip: false,
            },
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: 64,
        };
        let srv = RealityVlessServer::new(
            base_cfg.clone(),
            Arc::clone(&guard),
            Arc::new(DirectTestOutbound),
        )
        .unwrap();

        let srv_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(srv_lis, sd).await;
        });

        let cli_cfg = RealityClientConfig {
            server_name: "dest.test".to_string(),
            public_key: pub_bytes,
            short_id: short_id.to_vec(),
            fingerprint: Fingerprint::Firefox,
            alpn: vec![],
        };

        // 1. Private IP 127.0.0.1 blocked when acl.allow_private = false -> EOF without echo.
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let req = build_vless_tcp_req(client_uuid, echo_port, b"BLOCKED");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = timeout(Duration::from_secs(2), tls.read_to_end(&mut buf)).await;
            assert!(!buf.ends_with(b"BLOCKED"), "private target must be blocked");
        }

        // 2. Vision flow rejected when allow_vision = false.
        let build_vision_req = |port: u16, payload: &[u8]| {
            let flow = b"xtls-rprx-vision";
            let mut addons = Vec::with_capacity(2 + flow.len());
            addons.push(0x0a); // protobuf field 1 (Flow), wire type 2
            addons.push(flow.len() as u8);
            addons.extend_from_slice(flow);

            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(addons.len() as u8);
            req.extend_from_slice(&addons);
            req.push(VLESS_CMD_TCP);
            req.extend_from_slice(&port.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            req.extend_from_slice(payload);
            req
        };
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let req = build_vision_req(echo_port, b"NO-VISION");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = timeout(Duration::from_secs(2), tls.read_to_end(&mut buf)).await;
            assert!(
                buf.is_empty(),
                "vision request must be rejected when allow_vision=false"
            );
        }

        // 3. Hot reload: allow_private=true, allow_vision=true -> QUIC UDP/443 still rejected, TCP succeeds!
        let mut reloaded = base_cfg;
        reloaded.acl.allow_private = true;
        reloaded.allow_vision = true;
        srv.reload_config(reloaded).unwrap();

        // 3a. QUIC UDP/443 rejected even with allow_private=true.
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(0x00);
            req.push(VLESS_CMD_UDP);
            req.extend_from_slice(&443u16.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let mut buf = Vec::new();
            let _ = timeout(Duration::from_secs(2), tls.read_to_end(&mut buf)).await;
            assert!(
                buf.len() <= 2,
                "UDP/443 must close immediately without data"
            );
        }

        // 3b. Plain TCP after reload succeeds!
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let req = build_vless_tcp_req(client_uuid, echo_port, b"RELOADED-OK");
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = vec![0u8; 2 + 11];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp[..2], &[0x00, 0x00]);
            assert_eq!(&resp[2..], b"RELOADED-OK");
        }

        shutdown.cancel();
        dest_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn e2e_reality_full_duplex_vision_mux_udp_and_config_guards() {
        // 1. Config validation guards (dest, max_concurrent_conns, version bounds, duplicate UUID).
        let (priv_b64, pub_b64) = awgm_crypto::generate_reality_keypair();
        let priv_bytes = awgm_crypto::decode_reality_key(&priv_b64).unwrap();
        let pub_bytes = awgm_crypto::decode_reality_key(&pub_b64).unwrap();
        let short_id = parse_reality_short_id("11223344").unwrap();
        let client_uuid = Uuid::new_v4();

        let make_cfg = |dest: &str| RealityServerConfig {
            private_key: SecretKey32::new(priv_bytes),
            short_ids: vec![short_id],
            server_names: vec!["dest.test".to_string()],
            dest: dest.to_string(),
            max_time_diff_secs: 300,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: true,
            reject_udp_443: true,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 4,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: 64,
        };
        assert!(make_cfg(":443").normalized().is_err());
        assert!(make_cfg("bad host:443").normalized().is_err());
        let mut too_many = make_cfg("127.0.0.1:443");
        too_many.max_concurrent_conns = 100_000;
        assert!(too_many.normalized().is_err());
        let mut bad_ver = make_cfg("127.0.0.1:443");
        bad_ver.min_client_ver = Some([2, 0, 0]);
        bad_ver.max_client_ver = Some([1, 8, 0]);
        assert!(bad_ver.normalized().is_err());
        let mut dup_uuid = make_cfg("127.0.0.1:443");
        dup_uuid.clients.push(VlessClientSpec {
            uuid: client_uuid,
            max_ips: 1,
        });
        assert!(dup_uuid.normalized().is_err());

        // 2. Start cover dest + TCP echo + UDP echo + REALITY server (with allow_vision = true).
        let (dest_addr, dest_task) = spawn_mock_tls13_dest(false).await;
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_lis.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], from).await;
            }
        });

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let srv = RealityVlessServer::new(
            make_cfg(&dest_addr.to_string()),
            Arc::clone(&guard),
            Arc::new(DirectTestOutbound),
        )
        .unwrap();
        let srv_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(srv_lis, sd).await;
        });

        let cli_cfg = RealityClientConfig {
            server_name: "dest.test".to_string(),
            public_key: pub_bytes,
            short_id: short_id.to_vec(),
            fingerprint: Fingerprint::Firefox,
            alpn: vec![],
        };

        // 3. Enabled XTLS-Vision round-trip (verifying VisionState wrap/unwrap when allow_vision=true).
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let mut cli_vision = VisionState::new(*client_uuid.as_bytes());
            let mut wrapped = Vec::new();
            let did_wrap = cli_vision.wrap(b"VISION-HELLO-1234", true, &mut wrapped);
            let payload_bytes = if did_wrap {
                wrapped
            } else {
                b"VISION-HELLO-1234".to_vec()
            };

            let flow = b"xtls-rprx-vision";
            let mut addons = Vec::with_capacity(2 + flow.len());
            addons.push(0x0a);
            addons.push(flow.len() as u8);
            addons.extend_from_slice(flow);

            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(addons.len() as u8);
            req.extend_from_slice(&addons);
            req.push(VLESS_CMD_TCP);
            req.extend_from_slice(&echo_port.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            req.extend_from_slice(&payload_bytes);
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut raw_resp = vec![0u8; 256];
            let mut resp_acc = Vec::new();
            let mut unwrapped = Vec::new();
            let mut got_hdr = false;
            while unwrapped.len() < 17 {
                let n = timeout(Duration::from_secs(3), tls.read(&mut raw_resp))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                resp_acc.extend_from_slice(&raw_resp[..n]);
                if !got_hdr && resp_acc.len() >= 2 {
                    assert_eq!(&resp_acc[..2], &[0x00, 0x00]);
                    resp_acc.drain(..2);
                    got_hdr = true;
                }
                if got_hdr && !resp_acc.is_empty() {
                    let chunk = std::mem::take(&mut resp_acc);
                    cli_vision.unwrap_into(&chunk, &mut unwrapped).unwrap();
                }
            }
            assert_eq!(&unwrapped[..17], b"VISION-HELLO-1234");
        }

        // 4. Mux.Cool UDP sub-session + MUX_STATUS_END half-close drain.
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let mut req = Vec::new();
            req.push(0x00);
            req.extend_from_slice(client_uuid.as_bytes());
            req.push(0x00);
            req.push(VLESS_CMD_MUX);
            // Sub 2: UDP New + Data "MUX-UDP"
            req.extend_from_slice(&12u16.to_be_bytes());
            req.extend_from_slice(&2u16.to_be_bytes());
            req.push(MUX_STATUS_NEW);
            req.push(MUX_OPT_DATA);
            req.push(MUX_NET_UDP);
            req.extend_from_slice(&udp_port.to_be_bytes());
            req.push(VLESS_ADDR_IPV4);
            req.extend_from_slice(&[127, 0, 0, 1]);
            req.extend_from_slice(&7u16.to_be_bytes());
            req.extend_from_slice(b"MUX-UDP");
            // Sub 2: clean half-close MUX_STATUS_END (opt=0)
            req.extend_from_slice(&4u16.to_be_bytes());
            req.extend_from_slice(&2u16.to_be_bytes());
            req.push(MUX_STATUS_END);
            req.push(0x00);
            tls.write_all(&req).await.unwrap();
            tls.flush().await.unwrap();

            let mut hdr = [0u8; 2];
            tls.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x00, 0x00]);
            let mut mlen = [0u8; 2];
            tls.read_exact(&mut mlen).await.unwrap();
            let meta_len = u16::from_be_bytes(mlen) as usize;
            let mut meta = vec![0u8; meta_len];
            tls.read_exact(&mut meta).await.unwrap();
            assert_eq!(u16::from_be_bytes([meta[0], meta[1]]), 2);
            assert_eq!(meta[2], MUX_STATUS_KEEP);
            let mut dlen_b = [0u8; 2];
            tls.read_exact(&mut dlen_b).await.unwrap();
            let dlen = u16::from_be_bytes(dlen_b) as usize;
            let mut data = vec![0u8; dlen];
            tls.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"MUX-UDP");
        }

        // 5. Concurrent full-duplex load across 64 chunks to verify cancel-safety of Tls13ServerStream.
        {
            let tcp = TcpStream::connect(srv_addr).await.unwrap();
            let tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();
            let (mut r, mut w) = tokio::io::split(tls);
            let req = build_vless_tcp_req(client_uuid, echo_port, &[]);
            w.write_all(&req).await.unwrap();
            w.flush().await.unwrap();

            let writer = tokio::spawn(async move {
                let block = vec![0x5Au8; 2048];
                for _ in 0..32 {
                    w.write_all(&block).await.unwrap();
                }
                w.flush().await.unwrap();
            });
            let mut hdr = [0u8; 2];
            r.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x00, 0x00]);
            let mut total = vec![0u8; 32 * 2048];
            r.read_exact(&mut total).await.unwrap();
            assert!(total.iter().all(|&b| b == 0x5A));
            writer.await.unwrap();
        }

        shutdown.cancel();
        dest_task.abort();
        echo_task.abort();
        udp_task.abort();
    }

    #[test]
    fn test_reality_config_dest_validation() {
        let base_cfg = |dest: &str, names: Vec<&str>| RealityServerConfig {
            dest: dest.to_string(),
            server_names: names.into_iter().map(String::from).collect(),
            private_key: SecretKey32::new([0x11; 32]),
            short_ids: vec![[0xab, 0xcd, 0, 0, 0, 0, 0, 0]],
            max_time_diff_secs: 60,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: false,
            clients: vec![],
            acl: DestinationAcl::default(),
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            reject_udp_443: true,
            max_concurrent_conns: 128,
        };

        for bad in [
            "example.com:+443",
            "[example.com:443",
            "[2001:db8::1:443",
            "https://example.com:443",
            "a:b:443",
            "example.com/path",
            "example.com.:443",
            "example.com.",
            "example.com:0",
        ] {
            assert!(
                base_cfg(bad, vec![]).normalized().is_err(),
                "expected dest '{bad}' to be rejected"
            );
        }

        let ok_dom = base_cfg("Example.COM:8443", vec![]).normalized().unwrap();
        assert_eq!(ok_dom.dest, "Example.COM:8443");
        assert_eq!(ok_dom.server_names, vec!["example.com"]);

        let ok_v6 = base_cfg("[2001:db8::1]:8443", vec!["example.com"])
            .normalized()
            .unwrap();
        assert_eq!(ok_v6.dest, "[2001:db8::1]:8443");
    }

    #[tokio::test]
    async fn test_reality_empty_probe_skips_dest_dial_and_mux_small_frame_burst() {
        use std::sync::atomic::{AtomicUsize, Ordering as StdOrdering};

        // 1. Cover `dest` counting how many times it is dialed.
        let dest_dials = Arc::new(AtomicUsize::new(0));
        let dest_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_lis.local_addr().unwrap().port();
        let dials_c = Arc::clone(&dest_dials);
        let dest_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = dest_lis.accept().await else {
                    break;
                };
                dials_c.fetch_add(1, StdOrdering::Relaxed);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; len];
                    if s.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let ch = parse_client_hello(body).unwrap();
                    let mut sh = Vec::new();
                    sh.push(0x02);
                    let len_pos = sh.len();
                    sh.extend_from_slice(&[0, 0, 0]);
                    sh.extend_from_slice(&[0x03, 0x03]);
                    sh.extend_from_slice(&[0x42u8; 32]);
                    sh.push(32);
                    sh.extend_from_slice(&ch.session_id);
                    sh.extend_from_slice(&0x1301u16.to_be_bytes());
                    sh.push(0x00);
                    let mut exts = Vec::new();
                    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                    exts.extend_from_slice(&0x0033u16.to_be_bytes());
                    exts.extend_from_slice(&36u16.to_be_bytes());
                    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
                    exts.extend_from_slice(&32u16.to_be_bytes());
                    exts.extend_from_slice(&[0x55u8; 32]);
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);
                    let sh_body_len = sh.len() - 4;
                    sh[len_pos] = ((sh_body_len >> 16) & 0xff) as u8;
                    sh[len_pos + 1] = ((sh_body_len >> 8) & 0xff) as u8;
                    sh[len_pos + 2] = (sh_body_len & 0xff) as u8;
                    let mut out = Vec::new();
                    out.extend_from_slice(&[0x16, 0x03, 0x03]);
                    out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                    out.extend_from_slice(&sh);
                    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    for plen in [32usize, 1200, 128, 64] {
                        out.push(TLS_REC_APPDATA);
                        out.extend_from_slice(&[0x03, 0x03]);
                        out.extend_from_slice(&(plen as u16).to_be_bytes());
                        out.resize(out.len() + plen, 0xaa);
                    }
                    let _ = s.write_all(&out).await;
                    let _ = s.flush().await;
                });
            }
        });

        // 2. TCP echo backend for Mux burst test.
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_lis.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let priv_raw = [0x31u8; 32];
        let pub_raw = PublicKey::from(&StaticSecret::from(priv_raw)).to_bytes();
        let short_id = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0];
        let client_uuid = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let cfg = RealityServerConfig {
            dest: format!("127.0.0.1:{dest_port}"),
            server_names: vec!["burst.example.com".to_string()],
            private_key: SecretKey32::new(priv_raw),
            short_ids: vec![short_id],
            max_time_diff_secs: 60,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: false,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            skip_dns_acl: true,
            resolve_opts: TargetResolveOptions::default(),
            reject_udp_443: true,
            max_concurrent_conns: 64,
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = RealityVlessServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // Empty TCP connect + immediate close MUST NOT trigger any outbound `dest` dial!
        for _ in 0..3 {
            let probe = TcpStream::connect(srv_addr).await.unwrap();
            drop(probe);
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            dest_dials.load(StdOrdering::Relaxed),
            0,
            "empty TCP probes must not dial cover dest"
        );

        // Burst of 40 small Mux TCP frames (> old 32-slot channel cap!) in ONE write must succeed!
        let cli_cfg = RealityClientConfig {
            server_name: "burst.example.com".to_string(),
            public_key: pub_raw,
            short_id: vec![0xde, 0xad, 0xbe, 0xef],
            fingerprint: Fingerprint::Firefox,
            alpn: Vec::new(),
        };
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = awgm_crypto::reality::Tls13Stream::connect_reality(tcp, &cli_cfg)
            .await
            .unwrap();
        let mut req = Vec::new();
        req.push(0x00);
        req.extend_from_slice(client_uuid.as_bytes());
        req.push(0x00);
        req.push(VLESS_CMD_MUX);
        // Sub 1 NEW TCP with 2B payload "ab"
        req.extend_from_slice(&12u16.to_be_bytes());
        req.extend_from_slice(&1u16.to_be_bytes());
        req.push(MUX_STATUS_NEW);
        req.push(MUX_OPT_DATA);
        req.push(MUX_NET_TCP);
        req.extend_from_slice(&echo_port.to_be_bytes());
        req.push(VLESS_ADDR_IPV4);
        req.extend_from_slice(&[127, 0, 0, 1]);
        req.extend_from_slice(&2u16.to_be_bytes());
        req.extend_from_slice(b"ab");
        // 39 small KEEP frames (40 total frames in one single write!)
        for _ in 0..39 {
            req.extend_from_slice(&4u16.to_be_bytes());
            req.extend_from_slice(&1u16.to_be_bytes());
            req.push(MUX_STATUS_KEEP);
            req.push(MUX_OPT_DATA);
            req.extend_from_slice(&2u16.to_be_bytes());
            req.extend_from_slice(b"ab");
        }
        tls.write_all(&req).await.unwrap();
        tls.flush().await.unwrap();

        let mut hdr = [0u8; 2];
        tls.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr, [0x00, 0x00]);
        let mut got = Vec::new();
        while got.len() < 80 {
            let mut mlen = [0u8; 2];
            timeout(Duration::from_secs(3), tls.read_exact(&mut mlen))
                .await
                .unwrap()
                .unwrap();
            let meta_len = u16::from_be_bytes(mlen) as usize;
            let mut meta = vec![0u8; meta_len];
            tls.read_exact(&mut meta).await.unwrap();
            assert_eq!(meta[2], MUX_STATUS_KEEP, "sub-session must not be aborted");
            let mut dlen_b = [0u8; 2];
            tls.read_exact(&mut dlen_b).await.unwrap();
            let dlen = u16::from_be_bytes(dlen_b) as usize;
            let mut data = vec![0u8; dlen];
            tls.read_exact(&mut data).await.unwrap();
            got.extend_from_slice(&data);
        }
        assert_eq!(got, b"ab".repeat(40));

        // 2 MiB full-duplex TCP echo exceeding OS socket buffers (verifies fair select! with no deadlock).
        {
            const TOTAL_BYTES: usize = 2 * 1024 * 1024;
            let tcp2 = TcpStream::connect(srv_addr).await.unwrap();
            let tls2 = awgm_crypto::reality::Tls13Stream::connect_reality(tcp2, &cli_cfg)
                .await
                .unwrap();
            let (mut r, mut w) = tokio::io::split(tls2);
            let hdr_req = build_vless_tcp_req(client_uuid, echo_port, &[]);
            w.write_all(&hdr_req).await.unwrap();
            w.flush().await.unwrap();

            let writer = tokio::spawn(async move {
                let block = vec![0x6bu8; 16 * 1024];
                let mut sent = 0usize;
                while sent < TOTAL_BYTES {
                    w.write_all(&block).await.unwrap();
                    sent += block.len();
                }
                w.flush().await.unwrap();
            });
            let mut resp_hdr = [0u8; 2];
            timeout(Duration::from_secs(5), r.read_exact(&mut resp_hdr))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp_hdr, [0x00, 0x00]);
            let mut recvd = 0usize;
            let mut buf = vec![0u8; 16 * 1024];
            while recvd < TOTAL_BYTES {
                let n = timeout(Duration::from_secs(5), r.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                assert!(buf[..n].iter().all(|&b| b == 0x6b));
                recvd += n;
            }
            writer.await.unwrap();
        }

        shutdown.cancel();
        dest_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn reality_vision_xudp_multitarget_end_to_end() {
        let mut priv_raw = [0u8; 32];
        priv_raw[0] = 0x55;
        priv_raw[31] = 0x41;
        let pub_raw = PublicKey::from(&StaticSecret::from(priv_raw)).to_bytes();
        let client_uuid = Uuid::new_v4();

        // Two distinct local UDP echo servers returning tagged replies
        let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp1_addr = udp1.local_addr().unwrap();
        let udp1_task = tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, peer)) = udp1.recv_from(&mut b).await {
                let mut reply = b"U1:".to_vec();
                reply.extend_from_slice(&b[..n]);
                let _ = udp1.send_to(&reply, peer).await;
            }
        });
        let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp2_addr = udp2.local_addr().unwrap();
        let udp2_task = tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, peer)) = udp2.recv_from(&mut b).await {
                let mut reply = b"U2:".to_vec();
                reply.extend_from_slice(&b[..n]);
                let _ = udp2.send_to(&reply, peer).await;
            }
        });

        // Minimal mock cover `dest` answering ServerHello template for REALITY handshake
        let dest_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_lis.local_addr().unwrap().port();
        let dest_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = dest_lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    if n < 5 {
                        return;
                    }
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if n < 5 + rec_len {
                        return;
                    }
                    let Some(ch) = parse_client_hello(buf[5..5 + rec_len].to_vec()) else {
                        return;
                    };
                    let mut sh = vec![0x02, 0x00, 0x00, 0x00, 0x03, 0x03];
                    sh.extend_from_slice(&[0x44u8; 32]);
                    sh.push(ch.session_id.len() as u8);
                    sh.extend_from_slice(&ch.session_id);
                    sh.extend_from_slice(&0x1301u16.to_be_bytes());
                    sh.push(0x00);
                    let mut exts = Vec::new();
                    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                    exts.extend_from_slice(&0x0033u16.to_be_bytes());
                    exts.extend_from_slice(&36u16.to_be_bytes());
                    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
                    exts.extend_from_slice(&32u16.to_be_bytes());
                    exts.extend_from_slice(&[0x55u8; 32]);
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);
                    let sh_body_len = sh.len() - 4;
                    sh[1] = ((sh_body_len >> 16) & 0xff) as u8;
                    sh[2] = ((sh_body_len >> 8) & 0xff) as u8;
                    sh[3] = (sh_body_len & 0xff) as u8;
                    let mut out = Vec::new();
                    out.extend_from_slice(&[0x16, 0x03, 0x03]);
                    out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                    out.extend_from_slice(&sh);
                    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    for plen in [32usize, 1200, 128, 64] {
                        out.push(TLS_REC_APPDATA);
                        out.extend_from_slice(&[0x03, 0x03]);
                        out.extend_from_slice(&(plen as u16).to_be_bytes());
                        out.resize(out.len() + plen, 0xaa);
                    }
                    let _ = s.write_all(&out).await;
                    let _ = s.flush().await;
                });
            }
        });

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let cfg = RealityServerConfig {
            private_key: SecretKey32::new(priv_raw),
            short_ids: vec![[0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0]],
            server_names: vec!["xudp.example.com".to_string()],
            dest: format!("127.0.0.1:{dest_port}"),
            max_time_diff_secs: 60,
            min_client_ver: None,
            max_client_ver: None,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            allow_vision: true,
            reject_udp_443: false,
            skip_dns_acl: true,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: 64,
        };
        let srv = RealityVlessServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_task = {
            let srv = Arc::clone(&srv);
            let sd = shutdown.clone();
            tokio::spawn(async move {
                let _ = srv.serve_listener(listener, sd).await;
            })
        };

        let cli_cfg = RealityClientConfig {
            server_name: "xudp.example.com".to_string(),
            public_key: pub_raw,
            short_id: vec![0x11, 0x22, 0x33, 0x44],
            fingerprint: Fingerprint::Chrome,
            alpn: Vec::new(),
        };
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let tls = Tls13Stream::connect_reality(tcp, &cli_cfg).await.unwrap();

        // Build VLESS Vision + CommandMux (0x03) header (no target address)
        const FLOW: &[u8] = b"xtls-rprx-vision";
        let mut req_hdr = Vec::new();
        req_hdr.push(0x00);
        req_hdr.extend_from_slice(client_uuid.as_bytes());
        req_hdr.push((2 + FLOW.len()) as u8);
        req_hdr.push(0x0A);
        req_hdr.push(FLOW.len() as u8);
        req_hdr.extend_from_slice(FLOW);
        req_hdr.push(VLESS_CMD_MUX);

        let mut vision_stream = awgm_crypto::vision::VisionTls13Stream::new(
            tls,
            *client_uuid.as_bytes(),
            req_hdr,
            false,
        );

        let encode_xudp = |status: u8, port: u16, payload: &[u8]| -> Vec<u8> {
            let mut f = Vec::new();
            f.extend_from_slice(&12u16.to_be_bytes());
            f.extend_from_slice(&0u16.to_be_bytes());
            f.push(status);
            f.push(MUX_OPT_DATA);
            f.push(MUX_NET_UDP);
            f.extend_from_slice(&port.to_be_bytes());
            f.push(VLESS_ADDR_IPV4);
            f.extend_from_slice(&[127, 0, 0, 1]);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            f.extend_from_slice(payload);
            f
        };

        // Send 10 XUDP packets alternating between udp1 and udp2 (crosses Vision filter_left=8 boundary!)
        for i in 0u8..10 {
            let status = if i == 0 {
                MUX_STATUS_NEW
            } else {
                MUX_STATUS_KEEP
            };
            let (dst_port, expected_prefix) = if i % 2 == 0 {
                (udp1_addr.port(), "U1:")
            } else {
                (udp2_addr.port(), "U2:")
            };
            let msg = format!("pkt-{i}");
            let frame = encode_xudp(status, dst_port, msg.as_bytes());
            vision_stream.write_all(&frame).await.unwrap();
            vision_stream.flush().await.unwrap();

            let mut fhdr = [0u8; 6];
            timeout(Duration::from_secs(3), vision_stream.read_exact(&mut fhdr))
                .await
                .unwrap()
                .unwrap();
            let meta_len = u16::from_be_bytes([fhdr[0], fhdr[1]]) as usize;
            assert_eq!(fhdr[4], MUX_STATUS_KEEP);
            let mut meta = vec![0u8; meta_len - 4];
            vision_stream.read_exact(&mut meta).await.unwrap();
            let reply_port = u16::from_be_bytes([meta[1], meta[2]]);
            assert_eq!(
                reply_port, dst_port,
                "reply must preserve exact UDP source port"
            );
            let mut dlen_b = [0u8; 2];
            vision_stream.read_exact(&mut dlen_b).await.unwrap();
            let dlen = u16::from_be_bytes(dlen_b) as usize;
            let mut body = vec![0u8; dlen];
            vision_stream.read_exact(&mut body).await.unwrap();
            assert_eq!(
                String::from_utf8(body).unwrap(),
                format!("{expected_prefix}{msg}")
            );
        }

        // Send both an InvalidInput domain override and an AddrNotAvailable DNS-failure override:
        // must drop ONLY those datagrams without tearing down the multiplexed XUDP sub-session!
        {
            for dom in [
                b"bad.override.local".as_slice(),
                b"nxdomain.invalid".as_slice(),
            ] {
                let mut bad_frame = Vec::new();
                let mlen = (4 + 1 + 2 + 1 + 1 + dom.len()) as u16;
                bad_frame.extend_from_slice(&mlen.to_be_bytes());
                bad_frame.extend_from_slice(&0u16.to_be_bytes());
                bad_frame.push(MUX_STATUS_KEEP);
                bad_frame.push(MUX_OPT_DATA);
                bad_frame.push(MUX_NET_UDP);
                bad_frame.extend_from_slice(&53u16.to_be_bytes());
                bad_frame.push(VLESS_ADDR_DOMAIN);
                bad_frame.push(dom.len() as u8);
                bad_frame.extend_from_slice(dom);
                bad_frame.extend_from_slice(&4u16.to_be_bytes());
                bad_frame.extend_from_slice(b"drop");
                vision_stream.write_all(&bad_frame).await.unwrap();
            }
            vision_stream.flush().await.unwrap();

            // Subsequent valid IPv4 packet on the SAME XUDP sub-session must still succeed!
            let ok_frame = encode_xudp(MUX_STATUS_KEEP, udp1_addr.port(), b"still-alive");
            vision_stream.write_all(&ok_frame).await.unwrap();
            vision_stream.flush().await.unwrap();

            let mut fhdr = [0u8; 6];
            timeout(Duration::from_secs(3), vision_stream.read_exact(&mut fhdr))
                .await
                .unwrap()
                .unwrap();
            let meta_len = u16::from_be_bytes([fhdr[0], fhdr[1]]) as usize;
            assert_eq!(fhdr[4], MUX_STATUS_KEEP);
            let mut meta = vec![0u8; meta_len - 4];
            vision_stream.read_exact(&mut meta).await.unwrap();
            let mut dlen_b = [0u8; 2];
            vision_stream.read_exact(&mut dlen_b).await.unwrap();
            let dlen = u16::from_be_bytes(dlen_b) as usize;
            let mut body = vec![0u8; dlen];
            vision_stream.read_exact(&mut body).await.unwrap();
            assert_eq!(body, b"U1:still-alive");
        }

        // Short (< 21 bytes) non-Vision MUX_STATUS_NEW followed by immediate TLS EOF must still
        // flush via `VisionState::flush_eof_pre`, spawn the sub-session, and deliver its reply!
        {
            let tcp_short = TcpStream::connect(srv_addr).await.unwrap();
            let mut tls_short = Tls13Stream::connect_reality(tcp_short, &cli_cfg)
                .await
                .unwrap();
            // VLESS Vision + CommandMux header + 18-byte raw MUX_STATUS_NEW UDP frame ("hi")
            let mut short_req = Vec::new();
            short_req.push(0x00);
            short_req.extend_from_slice(client_uuid.as_bytes());
            short_req.push((2 + FLOW.len()) as u8);
            short_req.push(0x0A);
            short_req.push(FLOW.len() as u8);
            short_req.extend_from_slice(FLOW);
            short_req.push(VLESS_CMD_MUX);
            let short_mux = encode_xudp(MUX_STATUS_NEW, udp1_addr.port(), b"hi");
            assert!(
                short_mux.len() < 21,
                "must trigger VisionState::flush_eof_pre"
            );
            short_req.extend_from_slice(&short_mux);
            tls_short.write_all(&short_req).await.unwrap();
            tls_short.flush().await.unwrap();
            tls_short.shutdown().await.unwrap();

            // Read server's VLESS 2-byte response header + Vision-wrapped MUX_STATUS_KEEP reply
            let mut resp = Vec::new();
            timeout(Duration::from_secs(3), tls_short.read_to_end(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(resp.len() >= 2 && resp[0] == 0x00 && resp[1] == 0x00);
            let mut rx_vis =
                awgm_crypto::vision::VisionState::new_with_direct(*client_uuid.as_bytes(), false);
            let mut plain = Vec::new();
            rx_vis.unwrap_into(&resp[2..], &mut plain).unwrap();
            assert!(
                plain.windows(5).any(|w| w == b"U1:hi"),
                "short flush_eof_pre MUX_STATUS_NEW must still receive U1:hi reply"
            );
        }

        shutdown.cancel();
        srv_task.abort();
        dest_task.abort();
        udp1_task.abort();
        udp2_task.abort();
    }

    #[test]
    fn reality_replay_cache_rejects_duplicates_and_respects_ttl_and_cap() {
        let mut cache = RealityReplayCache::new();
        let t0 = Instant::now();
        let ttl = Duration::from_secs(60);
        let sid_a = [0x11u8; 32];
        let sid_b = [0x22u8; 32];

        assert!(cache.check_and_insert(sid_a, t0, ttl));
        assert!(!cache.check_and_insert(sid_a, t0 + Duration::from_secs(10), ttl));
        assert!(cache.check_and_insert(sid_b, t0 + Duration::from_secs(10), ttl));
        // After TTL expires, sid_a is accepted again.
        assert!(cache.check_and_insert(sid_a, t0 + Duration::from_secs(61), ttl));
        assert!(!cache.check_and_insert(sid_a, t0 + Duration::from_secs(62), ttl));

        // Flood beyond REALITY_REPLAY_CACHE_CAP and ensure bounded size.
        let t_flood = t0 + Duration::from_secs(120);
        for i in 0..(REALITY_REPLAY_CACHE_CAP + 128) {
            let mut sid = [0u8; 32];
            sid[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(cache.check_and_insert(sid, t_flood, ttl));
        }
        assert_eq!(reality_replay_ttl(0), Duration::from_secs(300));
        assert_eq!(reality_replay_ttl(100), Duration::from_secs(300));
        assert_eq!(reality_replay_ttl(150), Duration::from_secs(301));
        assert_eq!(reality_replay_ttl(300), Duration::from_secs(601));
        assert!(cache.entries.len() <= REALITY_REPLAY_CACHE_CAP);
        assert!(cache.order.len() <= REALITY_REPLAY_CACHE_CAP * 2);
    }

    #[test]
    fn dest_flight_parses_2_3_4_records_and_avoids_split_cert_nst_misclassification() {
        // Build a minimal valid TLS 1.3 ServerHello + CCS prefix.
        let mut sh = Vec::new();
        sh.push(0x02);
        let len_pos = sh.len();
        sh.extend_from_slice(&[0, 0, 0]);
        sh.extend_from_slice(&[0x03, 0x03]);
        sh.extend_from_slice(&[0x42u8; 32]);
        sh.push(32);
        sh.extend_from_slice(&[0x99u8; 32]);
        sh.extend_from_slice(&0x1301u16.to_be_bytes());
        sh.push(0x00);
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&[0x55u8; 32]);
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);
        let sh_body_len = sh.len() - 4;
        sh[len_pos] = ((sh_body_len >> 16) & 0xff) as u8;
        sh[len_pos + 1] = ((sh_body_len >> 8) & 0xff) as u8;
        sh[len_pos + 2] = (sh_body_len & 0xff) as u8;

        let make_flight = |enc_lens: &[usize]| {
            let mut wire = Vec::new();
            wire.push(TLS_REC_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x03]);
            wire.extend_from_slice(&(sh.len() as u16).to_be_bytes());
            wire.extend_from_slice(&sh);
            wire.extend_from_slice(&[TLS_REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
            for &plen in enc_lens {
                wire.push(TLS_REC_APPDATA);
                wire.extend_from_slice(&[0x03, 0x03]);
                wire.extend_from_slice(&(plen as u16).to_be_bytes());
                wire.resize(wire.len() + plen, 0xaa);
            }
            wire
        };

        // 1 large coalesced record -> Complete immediately, no NST.
        match try_parse_dest_flight(&make_flight(&[1500])) {
            DestFlightParse::Complete(f) => {
                assert_eq!(f.enc_record_count, 1);
                assert_eq!(f.enc_record_lens[0], 1505);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Complete for 1 coalesced record, got {other:?}"),
        }

        // 2 split-cert records (both > 512B) -> Provisional with 2 records, NEVER misclassified as NST!
        match try_parse_dest_flight(&make_flight(&[1500, 1200])) {
            DestFlightParse::Provisional(f) => {
                assert_eq!(f.enc_record_count, 2);
                assert_eq!(f.enc_record_lens[0], 1505);
                assert_eq!(f.enc_record_lens[1], 1205);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Provisional for 2 split-cert records, got {other:?}"),
        }

        // 2 records (small EE + coalesced Cert+CV+Fin) -> Provisional with 2 records.
        match try_parse_dest_flight(&make_flight(&[40, 1400])) {
            DestFlightParse::Provisional(f) => {
                assert_eq!(f.enc_record_count, 2);
                assert_eq!(f.enc_record_lens[0], 45);
                assert_eq!(f.enc_record_lens[1], 1405);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Provisional for 2 records, got {other:?}"),
        }

        // 3 records (EE + Cert + CV+Fin) -> Provisional with 3 records.
        match try_parse_dest_flight(&make_flight(&[40, 1200, 160])) {
            DestFlightParse::Provisional(f) => {
                assert_eq!(f.enc_record_count, 3);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Provisional for 3 records, got {other:?}"),
        }

        // 4 split records + small NST -> Complete with nst_record_len set.
        match try_parse_dest_flight(&make_flight(&[40, 1200, 128, 64, 240])) {
            DestFlightParse::Complete(f) => {
                assert_eq!(f.enc_record_count, 4);
                assert_eq!(f.nst_record_len, 245);
            }
            other => panic!("expected Complete for 4 records + NST, got {other:?}"),
        }

        // 4 split records + oversized 5th record -> Complete with nst_record_len == 0.
        match try_parse_dest_flight(&make_flight(&[40, 1200, 128, 64, 1000])) {
            DestFlightParse::Complete(f) => {
                assert_eq!(f.enc_record_count, 4);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Complete with suppressed oversized NST, got {other:?}"),
        }

        // 2 complete records ending within 2 bytes of MAX_S2C_DEST_BYTES + 2 partial header bytes
        // -> must complete immediately instead of returning NeedMore and dropping at the 17 KiB cap.
        let prefix_len = 5 + sh.len() + 6;
        let first_payload = 8_000usize;
        let second_payload = MAX_S2C_DEST_BYTES - prefix_len - (5 + first_payload) - 5 - 2;
        let mut near_cap = make_flight(&[first_payload, second_payload]);
        near_cap.extend_from_slice(&[TLS_REC_APPDATA, 0x03]);
        assert_eq!(near_cap.len(), MAX_S2C_DEST_BYTES);
        match try_parse_dest_flight(&near_cap) {
            DestFlightParse::Complete(f) => {
                assert_eq!(f.enc_record_count, 2);
                assert_eq!(f.nst_record_len, 0);
            }
            other => panic!("expected Complete at MAX_S2C_DEST_BYTES-2 boundary, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mux_byte_budget_enforces_cap_and_releases_on_drop() {
        let budget = Arc::new(MuxByteBudget::new(1024));
        let p1 = budget.try_acquire(600).expect("first 600B must succeed");
        assert_eq!(budget.used_bytes(), 600);
        assert!(budget.try_acquire(500).is_none(), "must reject > 1024B");

        let b2 = Arc::clone(&budget);
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let waiter = tokio::spawn(async move {
            let deadline = TokioInstant::now() + Duration::from_secs(2);
            b2.acquire_until(500, deadline, &c2).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(p1);
        let p2 = waiter
            .await
            .unwrap()
            .expect("waiter must acquire once p1 drops");
        assert_eq!(budget.used_bytes(), 500);
        drop(p2);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[tokio::test]
    async fn e2e_reality_2record_dest_replay_rejection_and_full_duplex_tcp() {
        // Spawn a mock cover `dest` that sends ONLY 2 encrypted records (40B + 1400B) and keeps
        // the socket open for 3s (would previously stall 10s & fail over to cover fallback).
        let dest_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_lis.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = dest_lis.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut first = [0u8; 5];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let rec_len = u16::from_be_bytes([first[3], first[4]]) as usize;
                    let mut ch_body = vec![0u8; rec_len];
                    if s.read_exact(&mut ch_body).await.is_err() {
                        return;
                    }
                    let sid = if ch_body.len() >= 71 && ch_body[38] == 32 {
                        &ch_body[39..71]
                    } else {
                        &[0u8; 32][..]
                    };
                    let mut sh = Vec::new();
                    sh.push(0x02);
                    let len_pos = sh.len();
                    sh.extend_from_slice(&[0, 0, 0]);
                    sh.extend_from_slice(&[0x03, 0x03]);
                    sh.extend_from_slice(&[0x42u8; 32]);
                    sh.push(32);
                    sh.extend_from_slice(sid);
                    sh.extend_from_slice(&0x1301u16.to_be_bytes());
                    sh.push(0x00);
                    let mut exts = Vec::new();
                    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                    exts.extend_from_slice(&0x0033u16.to_be_bytes());
                    exts.extend_from_slice(&36u16.to_be_bytes());
                    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
                    exts.extend_from_slice(&32u16.to_be_bytes());
                    exts.extend_from_slice(&[0x55u8; 32]);
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);
                    let sh_body_len = sh.len() - 4;
                    sh[len_pos] = ((sh_body_len >> 16) & 0xff) as u8;
                    sh[len_pos + 1] = ((sh_body_len >> 8) & 0xff) as u8;
                    sh[len_pos + 2] = (sh_body_len & 0xff) as u8;

                    let mut wire = Vec::new();
                    wire.push(TLS_REC_HANDSHAKE);
                    wire.extend_from_slice(&[0x03, 0x03]);
                    wire.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                    wire.extend_from_slice(&sh);
                    wire.extend_from_slice(&[TLS_REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    // Exactly 2 encrypted records filled with 0xCC cover sentinel bytes.
                    for plen in [40usize, 1400] {
                        wire.push(TLS_REC_APPDATA);
                        wire.extend_from_slice(&[0x03, 0x03]);
                        wire.extend_from_slice(&(plen as u16).to_be_bytes());
                        wire.resize(wire.len() + plen, 0xCC);
                    }
                    let _ = s.write_all(&wire).await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                });
            }
        });

        // Simultaneous full-duplex TCP backend: writes 1 MiB down while reading 1 MiB up concurrently.
        const DUPLEX_BYTES: usize = 1024 * 1024;
        let duplex_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let duplex_port = duplex_lis.local_addr().unwrap().port();
        let duplex_task = tokio::spawn(async move {
            let Ok((stream, _)) = duplex_lis.accept().await else {
                return;
            };
            let (mut rd, mut wr) = stream.into_split();
            let writer = tokio::spawn(async move {
                let chunk = vec![0x5Au8; 16_384];
                let mut sent = 0usize;
                while sent < DUPLEX_BYTES {
                    let n = (DUPLEX_BYTES - sent).min(chunk.len());
                    wr.write_all(&chunk[..n]).await.unwrap();
                    sent += n;
                }
                wr.shutdown().await.unwrap();
            });
            let reader = tokio::spawn(async move {
                let mut buf = vec![0u8; 16_384];
                let mut got = 0usize;
                while got < DUPLEX_BYTES {
                    let n = rd.read(&mut buf).await.unwrap();
                    assert!(n > 0, "unexpected EOF on backend reader at {got}");
                    assert!(buf[..n].iter().all(|&b| b == 0xA5));
                    got += n;
                }
                got
            });
            let (w_res, r_res) = tokio::join!(writer, reader);
            w_res.unwrap();
            assert_eq!(r_res.unwrap(), DUPLEX_BYTES);
        });

        let (priv_b64, pub_b64) = awgm_crypto::generate_reality_keypair();
        let priv_bytes = awgm_crypto::decode_reality_key(&priv_b64).unwrap();
        let pub_bytes = awgm_crypto::decode_reality_key(&pub_b64).unwrap();
        let short_id = parse_reality_short_id("cafebabe").unwrap();
        let client_uuid = Uuid::new_v4();

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let cfg = RealityServerConfig {
            private_key: SecretKey32::new(priv_bytes),
            short_ids: vec![short_id],
            server_names: vec!["dest.test".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_secs: 300,
            min_client_ver: None,
            max_client_ver: None,
            allow_vision: false,
            reject_udp_443: true,
            clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 4,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: 64,
        };
        let srv =
            RealityVlessServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let srv_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&srv);
        let sd = shutdown.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_run.serve_listener(srv_lis, sd).await;
        });

        let cli_cfg = RealityClientConfig {
            server_name: "dest.test".to_string(),
            public_key: pub_bytes,
            short_id: short_id.to_vec(),
            fingerprint: Fingerprint::Firefox,
            alpn: vec![],
        };

        // Recording TCP tap to capture exact ClientHello bytes for replay test.
        let tap_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap_lis.local_addr().unwrap();
        let captured_ch = Arc::new(Mutex::new(Vec::<u8>::new()));
        let cap_clone = Arc::clone(&captured_ch);
        let tap_task = tokio::spawn(async move {
            let (mut c, _) = tap_lis.accept().await.unwrap();
            let mut s = TcpStream::connect(srv_addr).await.unwrap();
            let mut hdr = [0u8; 5];
            c.read_exact(&mut hdr).await.unwrap();
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; rlen];
            c.read_exact(&mut body).await.unwrap();
            {
                let mut g = cap_clone.lock().unwrap();
                g.extend_from_slice(&hdr);
                g.extend_from_slice(&body);
            }
            s.write_all(&hdr).await.unwrap();
            s.write_all(&body).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        });

        // 1. Handshake against 2-record cover `dest` must succeed promptly (< 2s, no 10s hang)
        //    AND transfer 1 MiB simultaneously in BOTH directions without deadlocking!
        let tcp = TcpStream::connect(tap_addr).await.unwrap();
        let tls = timeout(
            Duration::from_secs(2),
            Tls13Stream::connect_reality(tcp, &cli_cfg),
        )
        .await
        .expect("2-record dest handshake must not stall for 10s")
        .unwrap();

        let (mut cli_rd, mut cli_wr) = tokio::io::split(tls);
        let cli_send = tokio::spawn(async move {
            let req_hdr = build_vless_tcp_req(client_uuid, duplex_port, &[]);
            cli_wr.write_all(&req_hdr).await.unwrap();
            let chunk = vec![0xA5u8; 16_384];
            let mut sent = 0usize;
            while sent < DUPLEX_BYTES {
                let n = (DUPLEX_BYTES - sent).min(chunk.len());
                cli_wr.write_all(&chunk[..n]).await.unwrap();
                sent += n;
            }
            cli_wr.flush().await.unwrap();
            cli_wr.shutdown().await.unwrap();
        });
        let cli_recv = tokio::spawn(async move {
            let mut hdr = [0u8; 2];
            cli_rd.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x00, 0x00]);
            let mut buf = vec![0u8; 16_384];
            let mut got = 0usize;
            while got < DUPLEX_BYTES {
                let n = cli_rd.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF on client reader at {got}");
                assert!(buf[..n].iter().all(|&b| b == 0x5A));
                got += n;
            }
            got
        });
        let (s_res, r_res) = timeout(Duration::from_secs(10), async {
            tokio::join!(cli_send, cli_recv)
        })
        .await
        .expect("simultaneous bidirectional 1 MiB transfer must not deadlock");
        s_res.unwrap();
        assert_eq!(r_res.unwrap(), DUPLEX_BYTES);
        timeout(Duration::from_secs(5), duplex_task)
            .await
            .unwrap()
            .unwrap();

        // 2. Replaying the exact captured ClientHello MUST be rejected by RealityReplayCache
        //    and fall back transparently to cover `dest` (returning cover `dest`'s 0xCC records).
        let replay_bytes = captured_ch.lock().unwrap().clone();
        assert!(!replay_bytes.is_empty());
        let mut replay_tcp = TcpStream::connect(srv_addr).await.unwrap();
        replay_tcp.write_all(&replay_bytes).await.unwrap();
        replay_tcp.flush().await.unwrap();
        let mut got_replay = vec![0u8; 2048];
        let mut total = 0usize;
        let deadline = TokioInstant::now() + Duration::from_secs(2);
        while total < 200 {
            let Ok(Ok(n)) = timeout_at(deadline, replay_tcp.read(&mut got_replay[total..])).await
            else {
                break;
            };
            if n == 0 {
                break;
            }
            total += n;
        }
        assert!(
            got_replay[..total].windows(32).any(|w| w == [0xCCu8; 32]),
            "replayed ClientHello must fall back to cover dest (0xCC sentinel), got {total}B"
        );

        shutdown.cancel();
        tap_task.abort();
        srv_task.abort();
        dest_task.abort();
    }
}
