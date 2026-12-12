//! Native FiniteProto (`FP01` / `fp/1`) HTTP tunnel server.
//!
//! Wire-compatible with `awg-manager/c-core/xhttpd/finiteproto.c` and `crypto.c`:
//! - Universal HTTP methods (`POST`, `GET`, `HEAD`, `OPTIONS`, `DELETE`, `PUT`, `PATCH`).
//! - Dual request payload carrier: HTTP body (`Content-Length` / `Transfer-Encoding: chunked`)
//!   or lenient base64/base64url concatenation of `X-FP-Data` / `X-FP-Data-*` headers.
//! - Dual response header/body carrier: always emits `X-FP-Resp: <78-char base64url(58B)>`;
//!   `HEAD` clamps `max_down_bytes` to `2048`, emits `X-FP-Data: <base64url(payload)>` and
//!   `Content-Length: 0`; all other methods send `[58B header][payload]` as body.
//! - HMAC-SHA256 authentication (`X-FP-Auth: <client_id>:<ts_ms>:<nonce>:<sig_hex>`) with ±5 min
//!   clock-skew window, query-string secret guard, and FP v2 UUID-derived secret ban.
//! - `OPEN` / `UP` / `DOWN` / `CLOSE` over TCP, UDP (`[u16_be len][datagram]` stream reassembly),
//!   and VLESS-in-FP (TCP/UDP, rejecting MUX and QUIC UDP/443).
//! - Unified `ServerClientGuard` (IP limits, Last-IP-Wins, kick, traffic counters),
//!   `DestinationAcl`, live credential rotation/revocation, bounded per-session (2 MiB)
//!   and global (16 MiB / 8 MiB on 32-bit) buffers, and background idle/drained reaper.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use awgm_proto::{Outbound, PacketStream, ProxyStream, TargetAddr};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, WriteHalf,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::time::{Instant as TokioInstant, MissedTickBehavior, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::acl::DestinationAcl;
use crate::guard::{
    ClientLease, ClientSpec, ConnKind, ServerClientGuard, normalize_client_id, parse_client_ip,
};
use crate::util::{
    SecretKey32, TargetResolveOptions, cancel_or_timeout, is_http_token, link_cancellation,
    parse_ascii_hex_usize, parse_ascii_u64, read_bounded_line, strip_http_line_ending,
    write_all_vectored,
};
use crate::vless::{
    ResolveAclError, VLESS_CMD_TCP, VLESS_CMD_UDP, VlessClientSpec, dial_tcp_targets,
    dial_udp_targets, parse_vless_header, resolve_and_check_targets_with_options,
};

type HmacSha256 = Hmac<Sha256>;

pub const FP_MAGIC: [u8; 4] = *b"FP01";
pub const FP_PROTO_VERSION: &str = "fp/1";
pub const FP_REQ_HEADER_SIZE: usize = 54;
pub const FP_RESP_HEADER_SIZE: usize = 58;
pub const FP_RESP_HEADER_B64_LEN: usize = 78;

pub const FP_OP_OPEN: u8 = 1;
pub const FP_OP_UP: u8 = 2;
pub const FP_OP_DOWN: u8 = 3;
pub const FP_OP_CLOSE: u8 = 4;

pub const FP_REQ_FLAG_EOF: u8 = 0x01;

pub const FP_STATUS_OK: u8 = 0;
pub const FP_STATUS_BAD_REQUEST: u8 = 1;
pub const FP_STATUS_UNAUTHORIZED: u8 = 2;
pub const FP_STATUS_FORBIDDEN: u8 = 3;
pub const FP_STATUS_UNKNOWN_SESSION: u8 = 4;
pub const FP_STATUS_RESOURCE_LIMIT: u8 = 5;
pub const FP_STATUS_BACKPRESSURE: u8 = 6;
pub const FP_STATUS_DIAL_ERROR: u8 = 7;

pub const FP_RESP_FLAG_TARGET_EOF: u8 = 0x01;
pub const FP_RESP_FLAG_TARGET_RESET: u8 = 0x02;
pub const FP_RESP_FLAG_SESSION_CLOSED: u8 = 0x04;

pub const FP_MAX_SESSIONS: usize = 512;
pub const FP_MAX_PENDING_UP: usize = 16;
pub const FP_MAX_REQ_PAYLOAD: usize = 256 * 1024;
pub const FP_MAX_RESP_PAYLOAD: usize = 512 * 1024;
pub const FP_HEAD_MAX_DOWN_BYTES: usize = 2048;
pub const FP_MAX_SESS_BUF: usize = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "32")]
pub const FP_MAX_GLOBAL_BUF: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "32"))]
pub const FP_MAX_GLOBAL_BUF: usize = 16 * 1024 * 1024;

const FP_MAX_PATH_BYTES: usize = 511;
const FP_MAX_QUERY_BYTES: usize = 4095;
const FP_MAX_REQUEST_LINE_BYTES: usize = FP_MAX_PATH_BYTES + FP_MAX_QUERY_BYTES + 64;
const FP_MAX_HEADERS: usize = 128;
const FP_MAX_HEADER_BYTES: usize = 65_536;
const FP_MAX_HTTP_BODY_BYTES: usize = FP_REQ_HEADER_SIZE + FP_MAX_REQ_PAYLOAD;
const FP_MAX_CONCURRENT_PREAUTH_BODIES: usize = 24;
const FP_MAX_HEADER_DATA_BYTES: usize = 65_536;
const FP_MAX_CHUNK_LINE_BYTES: usize = 128;
const FP_MAX_TRAILER_LINES: usize = 32;
const FP_MAX_TRAILER_BYTES: usize = 4096;
const FP_MAX_CONCURRENT_CONNS: usize = 1024;
const FP_AUTH_SKEW_MS: i128 = 300_000;
const FP_MAX_CLIENT_ID_LEN: usize = 63;
const FP_MIN_NONCE_LEN: usize = 16;
const FP_MAX_NONCE_LEN: usize = 128;

pub const FP_IO_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
pub const FP_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const FP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const FP_DOWN_WAIT_TIMEOUT: Duration = Duration::from_millis(100);
const FP_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const FP_DRAINED_TIMEOUT: Duration = Duration::from_secs(10);
const FP_REAPER_INTERVAL: Duration = Duration::from_secs(2);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);

/// Authorized FiniteProto credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpCredential {
    pub client_id: String,
    pub secret: SecretKey32,
    /// Optional explicit owner UUID in `ServerClientGuard` (shared with VLESS clients).
    pub owner_uuid: Option<Uuid>,
    /// Per-client unique IP limit used when `owner_uuid` is `None` (`0` = unlimited).
    pub max_ips: u32,
}

/// Configuration for [`FpServer`].
#[derive(Debug, Clone)]
pub struct FpServerConfig {
    /// Accepted HTTP URL path prefixes (e.g. `["/fp"]`). Longest prefix wins.
    pub path_prefixes: Vec<String>,
    /// Authorized FP v2 credentials (every secret is validated against the UUID-derived ban).
    pub credentials: Vec<FpCredential>,
    /// Optional VLESS clients accepted inside `FP_OP_OPEN` (VLESS-in-FP).
    pub vless_clients: Vec<VlessClientSpec>,
    pub acl: DestinationAcl,
    /// Trusted local/reverse proxy peer IPs allowed to supply `X-Forwarded-For` / `CF-Connecting-IP`.
    pub trusted_proxies: Vec<IpAddr>,
    /// Explicitly opt in to honoring `CF-Connecting-IP` from `trusted_proxies` (default `false`).
    pub trust_cf_connecting_ip: bool,
    /// Skip local DNS resolution for domain targets when `acl.allow_private == false`
    /// (only set `true` when dialing through a remote proxy outbound that resolves DNS remotely).
    pub skip_dns_acl: bool,
    /// Optional custom DNS, port-53 forwarding, and SNI/Host sniffing resolution policy.
    pub resolve_opts: TargetResolveOptions,
    /// Session idle timeout (defaults to 120s).
    pub idle_timeout: Duration,
    /// Maximum active/dialing sessions (defaults to `FP_MAX_SESSIONS = 512`).
    pub max_sessions: usize,
    /// Maximum global buffer budget in bytes (defaults to `FP_MAX_GLOBAL_BUF`).
    pub max_global_buf_bytes: usize,
}

impl Default for FpServerConfig {
    fn default() -> Self {
        Self {
            path_prefixes: vec!["/fp".to_string()],
            credentials: Vec::new(),
            vless_clients: Vec::new(),
            acl: DestinationAcl::default(),
            trusted_proxies: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
            idle_timeout: FP_DEFAULT_IDLE_TIMEOUT,
            max_sessions: FP_MAX_SESSIONS,
            max_global_buf_bytes: FP_MAX_GLOBAL_BUF,
        }
    }
}

/// Parse a 64-character hex string into a 32-byte `SecretKey32`.
pub fn parse_fp_secret_hex(hex_str: &str) -> Result<SecretKey32> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        bail!(
            "FiniteProto secret must be exactly 64 hex chars (got {})",
            trimmed.len()
        );
    }
    let decoded =
        hex::decode(trimmed).map_err(|e| anyhow!("invalid FiniteProto hex secret: {e}"))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow!("FiniteProto secret must decode to 32 bytes"))?;
    Ok(SecretKey32::new(arr))
}

fn secret_matches_derived_uuid(secret: &[u8; 32], uuid: &Uuid) -> bool {
    let canon = uuid.hyphenated().to_string().to_ascii_lowercase();
    let v1_input = format!("awgm-fp-v1:{canon}");
    let h_v1 = Sha256::digest(v1_input.as_bytes());
    let h_raw = Sha256::digest(uuid.as_bytes());
    let ascii_hex = uuid.simple().to_string().to_ascii_lowercase();

    let m1 = secret.ct_eq(h_v1.as_slice());
    let m2 = secret.ct_eq(h_raw.as_slice());
    let m3 = secret.ct_eq(ascii_hex.as_bytes());
    bool::from(m1 | m2 | m3)
}

/// Validate a FiniteProto v2 credential secret against the all-zero and UUID-derived secret bans
/// (matching `c-core/xhttpd/crypto.c` / `tests/xhttpd_audit_test.c`).
pub fn validate_fp_secret(
    secret: &SecretKey32,
    client_id: &str,
    owner_uuid: Option<Uuid>,
    vless_clients: &[VlessClientSpec],
) -> Result<()> {
    let cid = client_id.trim();
    if cid.is_empty() || cid.len() > FP_MAX_CLIENT_ID_LEN {
        bail!("FiniteProto client_id must be 1..={FP_MAX_CLIENT_ID_LEN} bytes");
    }
    if cid.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        bail!("FiniteProto client_id contains forbidden whitespace, control, or ':' character");
    }
    if secret.is_all_zero() {
        bail!("FiniteProto secret for '{cid}' must not be all-zero");
    }
    let bytes = secret.as_bytes();
    if let Ok(cid_uuid) = Uuid::parse_str(cid)
        && secret_matches_derived_uuid(bytes, &cid_uuid)
    {
        bail!("FiniteProto secret for '{cid}' is forbidden (derived from client_id UUID)");
    }
    if let Some(ou) = owner_uuid
        && secret_matches_derived_uuid(bytes, &ou)
    {
        bail!("FiniteProto secret for '{cid}' is forbidden (derived from owner_uuid)");
    }
    for vc in vless_clients {
        if secret_matches_derived_uuid(bytes, &vc.uuid) {
            bail!("FiniteProto secret for '{cid}' is forbidden (derived from VLESS client UUID)");
        }
    }
    Ok(())
}

/// Validate all credentials and normalize path prefixes in `FpServerConfig`.
pub fn validate_fp_config(cfg: &FpServerConfig) -> Result<()> {
    for cred in &cfg.credentials {
        validate_fp_secret(
            &cred.secret,
            &cred.client_id,
            cred.owner_uuid,
            &cfg.vless_clients,
        )?;
    }
    if cfg.max_sessions == 0 || cfg.max_sessions > 4096 {
        bail!("FiniteProto max_sessions must be 1..=4096");
    }
    if cfg.max_global_buf_bytes < 64 * 1024 {
        bail!("FiniteProto max_global_buf_bytes must be at least 65536");
    }
    Ok(())
}

fn normalize_path_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut p = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    Some(p)
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'/'
}

fn best_matching_prefix<'a>(path: &str, prefixes: &'a [String]) -> Option<&'a str> {
    prefixes
        .iter()
        .filter(|p| path_matches_prefix(path, p.as_str()))
        .max_by_key(|p| p.len())
        .map(String::as_str)
}

fn is_supported_fp_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("DELETE")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("PATCH")
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn query_has_forbidden_secret_param(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    const FORBIDDEN: [&str; 5] = ["token", "secret", "key", "auth", "password"];
    FORBIDDEN
        .iter()
        .any(|kw| contains_ascii_case_insensitive(query, kw))
}

/// Lenient base64/base64url decoder matching `c-core/xhttpd` (`X-FP-Data*`):
/// accepts both standard (`+`, `/`) and URL-safe (`-`, `_`) alphabets, skips `=`,
/// ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`), and `','`.
pub fn decode_fp_b64_lenient(input: &str) -> Result<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\t' | b'\r' | b'\n' | b',' => continue,
            _ => bail!("invalid base64 character in X-FP-Data"),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        bail!("invalid truncated base64 length in X-FP-Data");
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let (chunks, rem) = vals.as_chunks::<4>();
    for c in chunks {
        let n =
            ((c[0] as u32) << 18) | ((c[1] as u32) << 12) | ((c[2] as u32) << 6) | (c[3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    match rem.len() {
        0 => {}
        2 => {
            let n = ((rem[0] as u32) << 18) | ((rem[1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let n = ((rem[0] as u32) << 18) | ((rem[1] as u32) << 12) | ((rem[2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => unreachable!(),
    }
    Ok(out)
}

/// Decoded 54-byte FiniteProto request envelope + payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpRequestEnvelope<'a> {
    pub op: u8,
    pub flags: u8,
    pub sid: [u8; 16],
    pub up_offset: u64,
    pub ack_down_offset: u64,
    pub want_down_offset: u64,
    pub max_down_bytes: u32,
    pub payload: &'a [u8],
}

/// Encode a 54-byte FiniteProto request envelope + payload.
pub fn encode_fp_request(env: &FpRequestEnvelope<'_>) -> Result<Vec<u8>> {
    if env.payload.len() > FP_MAX_REQ_PAYLOAD {
        bail!("request payload exceeds FP_MAX_REQ_PAYLOAD");
    }
    let mut buf = Vec::with_capacity(FP_REQ_HEADER_SIZE + env.payload.len());
    buf.extend_from_slice(&FP_MAGIC);
    buf.push(env.op);
    buf.push(env.flags);
    buf.extend_from_slice(&env.sid);
    buf.extend_from_slice(&env.up_offset.to_be_bytes());
    buf.extend_from_slice(&env.ack_down_offset.to_be_bytes());
    buf.extend_from_slice(&env.want_down_offset.to_be_bytes());
    buf.extend_from_slice(&env.max_down_bytes.to_be_bytes());
    buf.extend_from_slice(&(env.payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(env.payload);
    Ok(buf)
}

/// Decode a 54-byte FiniteProto request envelope + payload.
pub fn decode_fp_request(raw: &[u8]) -> Result<FpRequestEnvelope<'_>> {
    if raw.len() < FP_REQ_HEADER_SIZE {
        bail!("FP request shorter than 54 bytes");
    }
    if raw[0..4] != FP_MAGIC {
        bail!("invalid FP magic");
    }
    let plen = u32::from_be_bytes([raw[50], raw[51], raw[52], raw[53]]) as usize;
    if plen > FP_MAX_REQ_PAYLOAD {
        bail!("FP request payload length exceeds maximum");
    }
    if raw.len() != FP_REQ_HEADER_SIZE + plen {
        bail!("FP request frame length mismatch");
    }
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&raw[6..22]);
    Ok(FpRequestEnvelope {
        op: raw[4],
        flags: raw[5],
        sid,
        up_offset: u64::from_be_bytes(raw[22..30].try_into().unwrap()),
        ack_down_offset: u64::from_be_bytes(raw[30..38].try_into().unwrap()),
        want_down_offset: u64::from_be_bytes(raw[38..46].try_into().unwrap()),
        max_down_bytes: u32::from_be_bytes(raw[46..50].try_into().unwrap()),
        payload: &raw[FP_REQ_HEADER_SIZE..],
    })
}

/// 58-byte FiniteProto response envelope + optional payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FpResponseEnvelope {
    pub status: u8,
    pub flags: u8,
    pub sid: [u8; 16],
    pub acked_up_offset: u64,
    pub down_offset_start: u64,
    pub down_offset_end: u64,
    pub target_eof_offset: u64,
    pub payload: Vec<u8>,
}

impl FpResponseEnvelope {
    fn error(status: u8, flags: u8, sid: [u8; 16], acked_up_offset: u64) -> Self {
        Self {
            status,
            flags,
            sid,
            acked_up_offset,
            down_offset_start: 0,
            down_offset_end: 0,
            target_eof_offset: 0,
            payload: Vec::new(),
        }
    }

    pub fn encode_header(&self) -> [u8; FP_RESP_HEADER_SIZE] {
        let mut hdr = [0u8; FP_RESP_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&FP_MAGIC);
        hdr[4] = self.status;
        hdr[5] = self.flags;
        hdr[6..22].copy_from_slice(&self.sid);
        hdr[22..30].copy_from_slice(&self.acked_up_offset.to_be_bytes());
        hdr[30..38].copy_from_slice(&self.down_offset_start.to_be_bytes());
        hdr[38..46].copy_from_slice(&self.down_offset_end.to_be_bytes());
        hdr[46..54].copy_from_slice(&self.target_eof_offset.to_be_bytes());
        let plen = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
        hdr[54..58].copy_from_slice(&plen.to_be_bytes());
        hdr
    }

    pub fn decode_header(raw: &[u8]) -> Result<(Self, usize)> {
        if raw.len() < FP_RESP_HEADER_SIZE {
            bail!("FP response shorter than 58 bytes");
        }
        if raw[0..4] != FP_MAGIC {
            bail!("invalid FP response magic");
        }
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&raw[6..22]);
        let plen = u32::from_be_bytes([raw[54], raw[55], raw[56], raw[57]]) as usize;
        Ok((
            Self {
                status: raw[4],
                flags: raw[5],
                sid,
                acked_up_offset: u64::from_be_bytes(raw[22..30].try_into().unwrap()),
                down_offset_start: u64::from_be_bytes(raw[30..38].try_into().unwrap()),
                down_offset_end: u64::from_be_bytes(raw[38..46].try_into().unwrap()),
                target_eof_offset: u64::from_be_bytes(raw[46..54].try_into().unwrap()),
                payload: Vec::new(),
            },
            plen,
        ))
    }
}

/// Compute FiniteProto `fp/1` HMAC-SHA256 authentication tag.
pub fn compute_fp_hmac(
    secret: &SecretKey32,
    method: &str,
    path: &str,
    client_id: &str,
    ts_str: &str,
    nonce_hex: &str,
    raw_fp_bytes: &[u8],
) -> [u8; 32] {
    let body_hash = Sha256::digest(raw_fp_bytes);
    compute_fp_hmac_with_hash(
        secret,
        method,
        path,
        client_id,
        ts_str,
        nonce_hex,
        body_hash.as_slice(),
    )
}

fn compute_fp_hmac_with_hash(
    secret: &SecretKey32,
    method: &str,
    path: &str,
    client_id: &str,
    ts_str: &str,
    nonce_hex: &str,
    body_sha256: &[u8],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(FP_PROTO_VERSION.as_bytes());
    mac.update(&[0]);
    mac.update(method.as_bytes());
    mac.update(&[0]);
    mac.update(path.as_bytes());
    mac.update(&[0]);
    mac.update(client_id.as_bytes());
    mac.update(&[0]);
    mac.update(ts_str.as_bytes());
    mac.update(&[0]);
    mac.update(nonce_hex.as_bytes());
    mac.update(&[0]);
    mac.update(body_sha256);
    let out = mac.finalize().into_bytes();
    let mut sig = [0u8; 32];
    sig.copy_from_slice(&out);
    sig
}

fn sid_is_zero(sid: &[u8; 16]) -> bool {
    bool::from(sid.ct_eq(&[0u8; 16]))
}

fn random_nonzero_sid() -> Result<[u8; 16]> {
    let mut sid = [0u8; 16];
    for _ in 0..8 {
        awgm_crypto::random_bytes(&mut sid)?;
        if !sid_is_zero(&sid) {
            return Ok(sid);
        }
    }
    bail!("CSPRNG returned zero session ID repeatedly")
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn parse_strict_i64(s: &str) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_host_port_payload(payload: &[u8]) -> Option<TargetAddr> {
    if payload.is_empty() || payload.len() > 319 {
        return None;
    }
    let s = std::str::from_utf8(payload).ok()?.trim();
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (host_part, port_str) = s.rsplit_once(':')?;
    if host_part.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let host = if let Some(inner) = host_part
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
    {
        inner
    } else if host_part.contains(':') {
        // Unbracketed IPv6 literal is ambiguous / invalid in host:port.
        return None;
    } else {
        host_part
    };
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    Some(TargetAddr::from_host_port(host, port))
}

struct GlobalBufBudget {
    used: AtomicUsize,
    max_bytes: AtomicUsize,
    space_notify: Notify,
}

impl GlobalBufBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max_bytes: AtomicUsize::new(max_bytes),
            space_notify: Notify::new(),
        }
    }

    fn set_max(&self, max_bytes: usize) {
        self.max_bytes.store(max_bytes, Ordering::Release);
        self.space_notify.notify_waiters();
    }

    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn try_reserve(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let max_buf = self.max_bytes.load(Ordering::Acquire);
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            if n > max_buf || cur > max_buf - n {
                return false;
            }
            match self
                .used
                .compare_exchange_weak(cur, cur + n, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_reserve_up_to(&self, want: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let max_buf = self.max_bytes.load(Ordering::Acquire);
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            if cur >= max_buf {
                return 0;
            }
            let take = want.min(max_buf - cur);
            match self.used.compare_exchange_weak(
                cur,
                cur + take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(n);
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        self.space_notify.notify_waiters();
    }
}

enum FpUpstreamWriter {
    Tcp(WriteHalf<ProxyStream>),
    Udp {
        stream: Arc<dyn PacketStream>,
        target: TargetAddr,
    },
}

struct SessionLeases {
    primary: ClientLease,
    extra_cred: Option<ClientLease>,
}

impl SessionLeases {
    fn is_cancelled(&self) -> bool {
        self.primary.cancel_token().is_cancelled()
            || self
                .extra_cred
                .as_ref()
                .is_some_and(|l| l.cancel_token().is_cancelled())
    }

    fn cancel_watch(&self) -> LeaseCancelWatch {
        LeaseCancelWatch {
            primary: Some(self.primary.cancel_token()),
            extra: self.extra_cred.as_ref().map(ClientLease::cancel_token),
        }
    }
}

#[derive(Clone, Default)]
struct LeaseCancelWatch {
    primary: Option<CancellationToken>,
    extra: Option<CancellationToken>,
}

impl LeaseCancelWatch {
    fn is_cancelled(&self) -> bool {
        self.primary
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
            || self
                .extra
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
    }

    async fn cancelled(&self) {
        match (&self.primary, &self.extra) {
            (Some(a), Some(b)) => {
                tokio::select! {
                    _ = a.cancelled() => {}
                    _ = b.cancelled() => {}
                }
            }
            (Some(a), None) | (None, Some(a)) => a.cancelled().await,
            (None, None) => std::future::pending::<()>().await,
        }
    }
}

struct FpSessionState {
    dialing: bool,
    active: bool,
    closed: bool,
    last_active: Instant,

    next_up_offset: u64,
    client_eof_rcvd: bool,
    client_eof_offset: u64,
    client_half_closed: bool,
    pending_up: BTreeMap<u64, Vec<u8>>,
    pending_up_bytes: usize,

    base_acked_down: u64,
    generated_down: u64,
    max_sent_down: u64,
    unacked_down: VecDeque<u8>,
    target_eof: bool,
    target_reset: bool,

    udp_up_buf: Vec<u8>,
    /// Exact bytes currently reserved in `GlobalBufBudget` by this session.
    reserved_bytes: usize,
    leases: Option<SessionLeases>,
}

impl FpSessionState {
    fn new(leases: Option<SessionLeases>) -> Self {
        Self {
            dialing: true,
            active: false,
            closed: false,
            last_active: Instant::now(),
            next_up_offset: 0,
            client_eof_rcvd: false,
            client_eof_offset: 0,
            client_half_closed: false,
            pending_up: BTreeMap::new(),
            pending_up_bytes: 0,
            base_acked_down: 0,
            generated_down: 0,
            max_sent_down: 0,
            unacked_down: VecDeque::new(),
            target_eof: false,
            target_reset: false,
            udp_up_buf: Vec::new(),
            reserved_bytes: 0,
            leases,
        }
    }

    fn used_sess_bytes(&self) -> usize {
        self.unacked_down
            .len()
            .saturating_add(self.pending_up_bytes)
            .saturating_add(self.udp_up_buf.len())
    }

    /// Release all session buffers and return `(freed_budget_bytes, Option<SessionLeases>)`.
    /// Caller MUST drop the returned `SessionLeases` outside of any table/session lock.
    fn mark_closed_and_drain(&mut self) -> (usize, Option<SessionLeases>) {
        self.dialing = false;
        self.active = false;
        self.closed = true;
        self.pending_up.clear();
        self.pending_up_bytes = 0;
        self.unacked_down.clear();
        self.base_acked_down = self.generated_down;
        self.udp_up_buf.clear();
        let freed = std::mem::take(&mut self.reserved_bytes);
        let leases = self.leases.take();
        (freed, leases)
    }
}

struct FpSession {
    sid: [u8; 16],
    open_id: [u8; 16],
    owner_id_lower: String,
    owner_secret: SecretKey32,
    vless_owner: Option<Uuid>,
    is_udp: bool,
    idle_timeout: Duration,
    guard_client_id: String,
    cred_guard_client_id: Option<String>,
    up_lock: tokio::sync::Mutex<()>,
    tx: tokio::sync::Mutex<Option<FpUpstreamWriter>>,
    state: Mutex<FpSessionState>,
    notify: Notify,
    cancel: CancellationToken,
    budget: Arc<GlobalBufBudget>,
}

impl FpSession {
    fn owner_matches(&self, client_id: &str, secret: &SecretKey32) -> bool {
        self.owner_id_lower.eq_ignore_ascii_case(client_id) && &self.owner_secret == secret
    }

    fn record_lease_activity(&self, guard: &ServerClientGuard, up_bytes: u64, down_bytes: u64) {
        let (primary_slot, extra_slot) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.leases.as_ref() {
                Some(leases) => (
                    Some((
                        leases.primary.norm_ip().to_string(),
                        leases.primary.slot_gen(),
                    )),
                    leases
                        .extra_cred
                        .as_ref()
                        .map(|l| (l.norm_ip().to_string(), l.slot_gen())),
                ),
                None => (None, None),
            }
        };
        if let Some((norm_ip, slot_gen)) = primary_slot {
            guard.record_slot_activity(
                &self.guard_client_id,
                &norm_ip,
                slot_gen,
                up_bytes,
                down_bytes,
            );
        } else {
            guard.add_traffic(&self.guard_client_id, up_bytes, down_bytes);
        }
        if let (Some(cred_id), Some((norm_ip, slot_gen))) =
            (self.cred_guard_client_id.as_deref(), extra_slot)
        {
            guard.record_slot_activity(cred_id, &norm_ip, slot_gen, 0, 0);
        }
    }

    fn close_and_cleanup(&self) -> Option<SessionLeases> {
        let (freed, leases) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.mark_closed_and_drain()
        };
        if freed > 0 {
            self.budget.release(freed);
        }
        self.cancel.cancel();
        self.notify.notify_waiters();
        leases
    }

    fn is_lease_cancelled(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
    }

    fn lease_cancel_watch(&self) -> LeaseCancelWatch {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.leases
            .as_ref()
            .map(SessionLeases::cancel_watch)
            .unwrap_or_default()
    }
}

impl Drop for FpSession {
    fn drop(&mut self) {
        let freed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut st.reserved_bytes)
        };
        if freed > 0 {
            self.budget.release(freed);
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OpenIdKey {
    owner_id_lower: String,
    secret_digest: [u8; 32],
    open_id: [u8; 16],
}

impl OpenIdKey {
    fn new(owner_id: &str, secret: &SecretKey32, open_id: [u8; 16]) -> Self {
        let d = Sha256::digest(secret.as_bytes());
        let mut secret_digest = [0u8; 32];
        secret_digest.copy_from_slice(&d);
        Self {
            owner_id_lower: owner_id.to_ascii_lowercase(),
            secret_digest,
            open_id,
        }
    }
}

struct FpTable {
    sessions: HashMap<[u8; 16], Arc<FpSession>>,
    open_index: HashMap<OpenIdKey, [u8; 16]>,
}

impl FpTable {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            open_index: HashMap::new(),
        }
    }
}

struct RuntimeConfig {
    path_prefixes: Vec<String>,
    credentials: Vec<FpCredential>,
    vless_clients: Vec<VlessClientSpec>,
    acl: DestinationAcl,
    trusted_proxies: Vec<IpAddr>,
    trust_cf_connecting_ip: bool,
    skip_dns_acl: bool,
    resolve_opts: TargetResolveOptions,
    idle_timeout: Duration,
    max_sessions: usize,
}

fn merge_max_ips(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn canonicalize_fp_client_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return uuid.hyphenated().to_string();
    }
    normalize_client_id(trimmed)
}

/// Pre-validated FiniteProto configuration ready for infallible hot-reload commit.
pub struct PreparedFpReload {
    rt: Arc<RuntimeConfig>,
    max_global: usize,
}

impl PreparedFpReload {
    /// Guard specs implied by this validated FiniteProto configuration.
    pub fn guard_specs(&self) -> Vec<ClientSpec> {
        self.rt.build_guard_specs()
    }
}

impl RuntimeConfig {
    fn from_config(cfg: FpServerConfig) -> Result<Self> {
        validate_fp_config(&cfg)?;
        let mut prefixes: Vec<String> = cfg
            .path_prefixes
            .iter()
            .filter_map(|p| normalize_path_prefix(p))
            .collect();
        prefixes.sort();
        prefixes.dedup();
        if prefixes.is_empty() {
            prefixes.push("/fp".to_string());
        }
        let idle_timeout = if cfg.idle_timeout.is_zero() {
            FP_DEFAULT_IDLE_TIMEOUT
        } else {
            cfg.idle_timeout
        };
        Ok(Self {
            path_prefixes: prefixes,
            credentials: cfg.credentials,
            vless_clients: cfg.vless_clients,
            acl: cfg.acl,
            trusted_proxies: cfg.trusted_proxies,
            trust_cf_connecting_ip: cfg.trust_cf_connecting_ip,
            skip_dns_acl: cfg.skip_dns_acl,
            resolve_opts: cfg.resolve_opts,
            idle_timeout,
            max_sessions: cfg.max_sessions,
        })
    }

    fn build_guard_specs(&self) -> Vec<ClientSpec> {
        let mut by_id: HashMap<String, u32> = HashMap::new();
        for vc in &self.vless_clients {
            let id = vc.canonical_id();
            by_id
                .entry(id)
                .and_modify(|cur| *cur = merge_max_ips(*cur, vc.max_ips))
                .or_insert(vc.max_ips);
        }
        for cred in &self.credentials {
            let id = if let Some(ou) = cred.owner_uuid {
                ou.hyphenated().to_string()
            } else {
                canonicalize_fp_client_id(&cred.client_id)
            };
            by_id
                .entry(id)
                .and_modify(|cur| *cur = merge_max_ips(*cur, cred.max_ips))
                .or_insert(cred.max_ips);
        }
        by_id
            .into_iter()
            .map(|(id, max_ips)| ClientSpec { id, max_ips })
            .collect()
    }

    fn is_session_authorized(
        &self,
        client_id: &str,
        secret: &SecretKey32,
        vless_owner: Option<Uuid>,
        guard_client_id: &str,
        cred_guard_client_id: Option<&str>,
    ) -> bool {
        let cred_matches = self.credentials.iter().any(|c| {
            if !c.client_id.eq_ignore_ascii_case(client_id) || &c.secret != secret {
                return false;
            }
            if let (Some(ou), Some(vu)) = (c.owner_uuid, vless_owner)
                && ou != vu
            {
                return false;
            }
            let eff_guard_id = if let Some(ou) = c.owner_uuid {
                ou.hyphenated().to_string()
            } else if let Some(vu) = vless_owner {
                vu.hyphenated().to_string()
            } else {
                canonicalize_fp_client_id(&c.client_id)
            };
            let eff_cred_guard_id = (c.owner_uuid.is_none() && vless_owner.is_some())
                .then(|| canonicalize_fp_client_id(&c.client_id))
                .filter(|cid| cid != &eff_guard_id);
            eff_guard_id == guard_client_id && eff_cred_guard_id.as_deref() == cred_guard_client_id
        });
        cred_matches
            && vless_owner.is_none_or(|vu| self.vless_clients.iter().any(|vc| vc.uuid == vu))
    }
}

#[cfg(target_pointer_width = "32")]
const FP_REPLAY_CACHE_MAX: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const FP_REPLAY_CACHE_MAX: usize = 16_384;
const FP_REPLAY_TTL_MS: i64 = (FP_AUTH_SKEW_MS as i64) * 2 + 1_000;

struct FpReplayCache {
    entries: HashMap<[u8; 32], i64>,
    order: VecDeque<([u8; 32], i64)>,
}

impl FpReplayCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn prune(&mut self, now_ms: i64) {
        while let Some(&(k, exp)) = self.order.front() {
            if exp > now_ms && self.entries.len() <= FP_REPLAY_CACHE_MAX {
                break;
            }
            self.order.pop_front();
            if self.entries.get(&k).copied() == Some(exp) {
                self.entries.remove(&k);
            }
        }
        if self.entries.len() > FP_REPLAY_CACHE_MAX {
            self.entries.retain(|_, &mut exp| exp > now_ms);
            while self.entries.len() > FP_REPLAY_CACHE_MAX {
                if let Some((k, exp)) = self.order.pop_front() {
                    if self.entries.get(&k).copied() == Some(exp) {
                        self.entries.remove(&k);
                    }
                } else {
                    self.entries.clear();
                    break;
                }
            }
        }
    }

    /// Returns `true` if `key` is fresh and was inserted; `false` if it was already seen
    /// within its replay window.
    fn check_and_insert(&mut self, key: [u8; 32], now_ms: i64) -> bool {
        self.prune(now_ms);
        if let Some(&exp) = self.entries.get(&key)
            && exp > now_ms
        {
            return false;
        }
        let exp = now_ms.saturating_add(FP_REPLAY_TTL_MS);
        self.entries.insert(key, exp);
        self.order.push_back((key, exp));
        if self.entries.len() > FP_REPLAY_CACHE_MAX {
            self.prune(now_ms);
        }
        true
    }
}

/// Native FiniteProto (`FP01` / `fp/1`) server.
pub struct FpServer {
    config: RwLock<Arc<RuntimeConfig>>,
    reload_mu: Mutex<()>,
    guard: Arc<ServerClientGuard>,
    outbound: Arc<dyn Outbound>,
    table: Mutex<FpTable>,
    replay_cache: Mutex<FpReplayCache>,
    budget: Arc<GlobalBufBudget>,
    conn_sem: Arc<Semaphore>,
    preauth_body_sem: Arc<Semaphore>,
    clock_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl FpServer {
    pub fn new(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>> {
        Self::with_clock(config, guard, outbound, Arc::new(current_epoch_ms))
    }

    /// Build the deduplicated `ServerClientGuard` client specs implied by `cfg`
    /// (`vless_clients` + `credentials` owner UUIDs / standalone FP IDs).
    pub fn build_guard_specs(cfg: &FpServerConfig) -> Result<Vec<ClientSpec>> {
        let rt = RuntimeConfig::from_config(cfg.clone())?;
        Ok(rt.build_guard_specs())
    }

    /// Construct an `FpServer` when the caller manages a shared `ServerClientGuard`
    /// (for example, when multiplexing VLESS XHTTP and FiniteProto on the same HTTP listener).
    pub fn new_without_guard_sync(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
    ) -> Result<Arc<Self>> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        Ok(Arc::new(Self {
            config: RwLock::new(rt),
            reload_mu: Mutex::new(()),
            guard,
            outbound,
            table: Mutex::new(FpTable::new()),
            replay_cache: Mutex::new(FpReplayCache::new()),
            budget: Arc::new(GlobalBufBudget::new(max_global)),
            conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_CONNS)),
            preauth_body_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_BODIES)),
            clock_ms: Arc::new(current_epoch_ms),
        }))
    }

    pub fn with_clock(
        config: FpServerConfig,
        guard: Arc<ServerClientGuard>,
        outbound: Arc<dyn Outbound>,
        clock_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Result<Arc<Self>> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        let specs = rt.build_guard_specs();
        guard.sync_clients(&specs);
        Ok(Arc::new(Self {
            config: RwLock::new(rt),
            reload_mu: Mutex::new(()),
            guard,
            outbound,
            table: Mutex::new(FpTable::new()),
            replay_cache: Mutex::new(FpReplayCache::new()),
            budget: Arc::new(GlobalBufBudget::new(max_global)),
            conn_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_CONNS)),
            preauth_body_sem: Arc::new(Semaphore::new(FP_MAX_CONCURRENT_PREAUTH_BODIES)),
            clock_ms,
        }))
    }

    pub fn guard(&self) -> &Arc<ServerClientGuard> {
        &self.guard
    }

    pub fn global_buf_used(&self) -> usize {
        self.budget.used()
    }

    pub fn active_session_count(&self) -> usize {
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        tbl.sessions.len()
    }

    /// Pre-validate a FiniteProto configuration for two-phase atomic hot-reload.
    pub fn prepare_reload(config: FpServerConfig) -> Result<PreparedFpReload> {
        let max_global = config.max_global_buf_bytes;
        let rt = Arc::new(RuntimeConfig::from_config(config)?);
        Ok(PreparedFpReload { rt, max_global })
    }

    /// Atomically reload configuration and immediately revoke/close any sessions
    /// whose `(client_id, secret)` credential is no longer active.
    pub fn reload_config(&self, config: FpServerConfig) -> Result<()> {
        let prepared = Self::prepare_reload(config)?;
        self.apply_prepared_reload(prepared, true);
        Ok(())
    }

    /// Atomically reload configuration and revoke removed sessions without calling
    /// `self.guard.sync_clients` (used when `self.guard` is synchronized centrally across
    /// multiplexed servers).
    pub fn reload_config_without_guard_sync(&self, config: FpServerConfig) -> Result<()> {
        let prepared = Self::prepare_reload(config)?;
        self.apply_prepared_reload(prepared, false);
        Ok(())
    }

    /// Infallibly install a pre-validated configuration and revoke removed sessions.
    pub fn apply_prepared_reload(&self, prepared: PreparedFpReload, sync_guard: bool) {
        let PreparedFpReload { rt, max_global } = prepared;
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.budget.set_max(max_global);
        if sync_guard {
            let specs = rt.build_guard_specs();
            self.guard.sync_clients(&specs);
        }

        // Install new config and evict revoked sessions atomically under `table -> config` lock order.
        let revoked: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut cfg_w = self.config.write().unwrap_or_else(|e| e.into_inner());
                *cfg_w = Arc::clone(&rt);
            }
            let mut to_remove = Vec::new();
            for (&sid, sess) in &tbl.sessions {
                if !rt.is_session_authorized(
                    &sess.owner_id_lower,
                    &sess.owner_secret,
                    sess.vless_owner,
                    &sess.guard_client_id,
                    sess.cred_guard_client_id.as_deref(),
                ) {
                    to_remove.push(sid);
                }
            }
            let mut evicted = Vec::with_capacity(to_remove.len());
            for sid in to_remove {
                if let Some(sess) = tbl.sessions.remove(&sid) {
                    let okey =
                        OpenIdKey::new(&sess.owner_id_lower, &sess.owner_secret, sess.open_id);
                    if tbl.open_index.get(&okey) == Some(&sid) {
                        tbl.open_index.remove(&okey);
                    }
                    evicted.push(sess);
                }
            }
            evicted
        };

        // Close evicted sessions and drop their leases strictly outside table/state locks.
        for sess in revoked {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    /// Close all active/dialing sessions (used on shutdown).
    pub fn close_all_sessions(&self) {
        let all: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            tbl.open_index.clear();
            tbl.sessions.drain().map(|(_, s)| s).collect()
        };
        for sess in all {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    /// Reap idle, drained, reset, or guard-evicted sessions.
    pub fn reap_stale_sessions(&self) {
        let now = Instant::now();
        let to_close: Vec<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let mut expired_sids = Vec::new();
            for (&sid, sess) in &tbl.sessions {
                let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    expired_sids.push(sid);
                    continue;
                }
                if st.leases.as_ref().is_some_and(SessionLeases::is_cancelled) {
                    expired_sids.push(sid);
                    continue;
                }
                if st.dialing {
                    continue;
                }
                let idle = now.saturating_duration_since(st.last_active);
                let mut limit = sess.idle_timeout;
                if (st.target_reset || (st.target_eof && st.unacked_down.is_empty()))
                    && limit > FP_DRAINED_TIMEOUT
                {
                    limit = FP_DRAINED_TIMEOUT;
                }
                if idle > limit {
                    expired_sids.push(sid);
                }
            }
            let mut out = Vec::with_capacity(expired_sids.len());
            for sid in expired_sids {
                if let Some(sess) = tbl.sessions.remove(&sid) {
                    let okey =
                        OpenIdKey::new(&sess.owner_id_lower, &sess.owner_secret, sess.open_id);
                    if tbl.open_index.get(&okey) == Some(&sid) {
                        tbl.open_index.remove(&okey);
                    }
                    out.push(sess);
                }
            }
            out
        };

        for sess in to_close {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }
    }

    fn remove_session_if_present(&self, sess: &Arc<FpSession>) {
        let removed = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let same = tbl
                .sessions
                .get(&sess.sid)
                .is_some_and(|cur| Arc::ptr_eq(cur, sess));
            if same {
                let s = tbl.sessions.remove(&sess.sid);
                let okey = OpenIdKey::new(&sess.owner_id_lower, &sess.owner_secret, sess.open_id);
                if tbl.open_index.get(&okey) == Some(&sess.sid) {
                    tbl.open_index.remove(&okey);
                }
                s
            } else {
                None
            }
        };
        let lease = if let Some(s) = removed {
            s.close_and_cleanup()
        } else {
            sess.close_and_cleanup()
        };
        drop(lease);
    }

    /// Serve incoming HTTP/1.1 connections on `listener` until `stop` is cancelled.
    pub async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        stop: CancellationToken,
    ) -> Result<()> {
        let reaper_server = Arc::clone(&self);
        let reaper_stop = stop.clone();
        let reaper_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(FP_REAPER_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = reaper_stop.cancelled() => break,
                    _ = ticker.tick() => reaper_server.reap_stale_sessions(),
                }
            }
        });

        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                res = listener.accept() => res,
            };
            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(ACCEPT_ERR_BACKOFF) => continue,
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            let Ok(permit) = Arc::clone(&self.conn_sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let srv = Arc::clone(&self);
            let conn_stop = stop.clone();
            tokio::spawn(async move {
                let _permit = permit;
                srv.handle_http_conn(stream, peer, conn_stop).await;
            });
        }

        reaper_handle.abort();
        self.close_all_sessions();
        Ok(())
    }

    /// Serve one HTTP/1.1 connection (supports keep-alive pipelined sequential requests).
    pub async fn handle_http_conn<S>(
        self: Arc<Self>,
        stream: S,
        peer: SocketAddr,
        stop: CancellationToken,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut reader = BufReader::with_capacity(8192, stream);
        let mut first_req = true;

        loop {
            let read_timeout = if first_req {
                FP_IO_HEADER_TIMEOUT
            } else {
                FP_KEEPALIVE_IDLE_TIMEOUT
            };
            first_req = false;

            if !self
                .handle_one_http_request(&mut reader, peer, read_timeout, &stop)
                .await
            {
                return;
            }
        }
    }

    /// Serve exactly ONE HTTP/1.1 request from `reader` and return `true` if the connection may
    /// remain open for subsequent keep-alive requests (leaving `reader` positioned cleanly at the
    /// start of the next request, including any already-buffered pipelined bytes).
    pub async fn handle_one_http_request<S>(
        self: &Arc<Self>,
        reader: &mut BufReader<S>,
        peer: SocketAddr,
        read_timeout: Duration,
        stop: &CancellationToken,
    ) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let head = tokio::select! {
            biased;
            _ = stop.cancelled() => return false,
            res = timeout(read_timeout, read_http_head(reader)) => match res {
                Ok(Ok(Some(head))) => head,
                Ok(Ok(None)) => return false, // clean EOF
                Ok(Err(HttpParseError::UriTooLong)) => {
                    let _ = write_plain_http(reader.get_mut(), 414, "URI Too Long", "uri too long\n", false, false, stop).await;
                    return false;
                }
                Ok(Err(HttpParseError::PayloadTooLarge)) => {
                    let _ = write_plain_http(reader.get_mut(), 413, "Payload Too Large", "payload too large\n", false, false, stop).await;
                    return false;
                }
                Ok(Err(HttpParseError::BadRequest)) => {
                    let _ = write_plain_http(reader.get_mut(), 400, "Bad Request", "bad request\n", false, false, stop).await;
                    return false;
                }
                Ok(Err(HttpParseError::Io)) | Err(_) => return false,
            },
        };

        self.dispatch_request(reader, head, peer, stop).await
    }

    /// Handle one parsed HTTP request head (pre-validating path/version/auth BEFORE reading body
    /// incrementally so unauthenticated requests cannot amplify memory).
    /// Returns `true` if connection may remain open for keep-alive.
    async fn dispatch_request<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        reader: &mut BufReader<S>,
        head: ParsedHttpHead,
        peer: SocketAddr,
        stop: &CancellationToken,
    ) -> bool {
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let is_head = head.method.eq_ignore_ascii_case("HEAD");
        let early_ka = head.keep_alive && !head.has_body_carrier;

        if !is_supported_fp_method(&head.method) {
            let _ = write_plain_http(
                reader.get_mut(),
                405,
                "Method Not Allowed",
                "method not allowed\n",
                is_head,
                false,
                stop,
            )
            .await;
            return false;
        }

        if best_matching_prefix(&head.path, &cfg.path_prefixes).is_none() {
            return write_plain_http(
                reader.get_mut(),
                404,
                "Not Found",
                "not found\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
        }

        if head.fp_version.is_none() && head.fp_auth.is_none() {
            return write_plain_http(
                reader.get_mut(),
                404,
                "Not Found",
                "not found\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
        }

        if cfg.credentials.is_empty() {
            return write_plain_http(
                reader.get_mut(),
                403,
                "Forbidden",
                "forbidden\n",
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
        }

        // 1. Query-string secret guard & X-FP-Version exact check -> 400 BAD_REQUEST (before reading body!).
        if query_has_forbidden_secret_param(&head.query)
            || head.fp_version.as_deref() != Some(FP_PROTO_VERSION)
        {
            let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
            return write_fp_response(
                reader.get_mut(),
                400,
                "Bad Request",
                &eresp,
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
        }

        // 2. Pre-validate X-FP-Auth format, timestamp skew, and known client_id BEFORE allocating body.
        let now_ms = (self.clock_ms)();
        if !precheck_fp_auth_head(&head, &cfg.credentials, now_ms) {
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            return write_fp_response(
                reader.get_mut(),
                401,
                "Unauthorized",
                &eresp,
                is_head,
                early_ka,
                stop,
            )
            .await
            .is_ok()
                && early_ka;
        }

        // 3. Read HTTP body incrementally (bounded, never pre-allocating declared length)
        //    under a strict pre-HMAC concurrency semaphore so unauthenticated body floods
        //    cannot allocate O(FP_MAX_CONCURRENT_CONNS * FP_MAX_HTTP_BODY_BYTES) RAM.
        let (body, preauth_body_permit) = if head.has_body_carrier {
            let Ok(permit) = self.preauth_body_sem.try_acquire() else {
                let _ = write_plain_http(
                    reader.get_mut(),
                    503,
                    "Service Unavailable",
                    "busy\n",
                    is_head,
                    false,
                    stop,
                )
                .await;
                return false;
            };
            let read_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return false,
                r = timeout(FP_IO_HEADER_TIMEOUT, read_http_body_incremental(reader, head.chunked, head.content_length)) => r,
            };
            match read_res {
                Ok(Ok(b)) => (b, Some(permit)),
                Ok(Err(HttpParseError::PayloadTooLarge)) => {
                    drop(permit);
                    let _ = write_plain_http(
                        reader.get_mut(),
                        413,
                        "Payload Too Large",
                        "payload too large\n",
                        is_head,
                        false,
                        stop,
                    )
                    .await;
                    return false;
                }
                Ok(Err(HttpParseError::BadRequest)) => {
                    drop(permit);
                    let _ = write_plain_http(
                        reader.get_mut(),
                        400,
                        "Bad Request",
                        "bad request\n",
                        is_head,
                        false,
                        stop,
                    )
                    .await;
                    return false;
                }
                Ok(Err(_)) | Err(_) => return false,
            }
        } else {
            (Vec::new(), None)
        };

        let req = ParsedHttpRequest {
            method: head.method,
            path: head.path,
            keep_alive: head.keep_alive,
            fp_auth: head.fp_auth,
            fp_data_raw: head.fp_data_raw,
            has_body_carrier: head.has_body_carrier,
            x_forwarded_for: head.x_forwarded_for,
            cf_connecting_ip: head.cf_connecting_ip,
        };
        let keep_alive = req.keep_alive;
        let writer = reader.get_mut();

        // Extract raw FP payload without cloning the HTTP body (body takes precedence over X-FP-Data* headers).
        let raw_fp_bytes: Vec<u8> = if req.has_body_carrier {
            body
        } else if !req.fp_data_raw.is_empty() {
            match decode_fp_b64_lenient(&req.fp_data_raw) {
                Ok(bytes) => bytes,
                Err(_) => {
                    let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
                    return write_fp_response(
                        writer,
                        400,
                        "Bad Request",
                        &eresp,
                        is_head,
                        keep_alive,
                        stop,
                    )
                    .await
                    .is_ok()
                        && keep_alive;
                }
            }
        } else {
            Vec::new()
        };

        // 4. Full X-FP-Auth HMAC verification -> 401 UNAUTHORIZED on any failure.
        let Some((matched_cred, replay_key)) =
            verify_fp_auth(&req, &cfg.credentials, &raw_fp_bytes, now_ms)
        else {
            // Free the unauthenticated body buffer BEFORE releasing `preauth_body_permit` and
            // awaiting the 401 write so slow/stalled writers cannot accumulate 256 KiB per conn.
            drop(raw_fp_bytes);
            drop(preauth_body_permit);
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            return write_fp_response(
                writer,
                401,
                "Unauthorized",
                &eresp,
                is_head,
                keep_alive,
                stop,
            )
            .await
            .is_ok()
                && keep_alive;
        };
        drop(preauth_body_permit);

        // 5. Decode 54-byte FP01 binary request envelope.
        let mut fpreq = match decode_fp_request(&raw_fp_bytes) {
            Ok(env) => env,
            Err(_) => {
                drop(raw_fp_bytes);
                let eresp = FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, [0u8; 16], 0);
                return write_fp_response(
                    writer,
                    400,
                    "Bad Request",
                    &eresp,
                    is_head,
                    keep_alive,
                    stop,
                )
                .await
                .is_ok()
                    && keep_alive;
            }
        };

        // 5b. Nonce replay protection within the ±5 min auth skew window.
        // Exact replays are rejected with 401, except idempotent HTTP retries of an `FP_OP_OPEN`
        // whose `OpenIdKey` still maps to an active session — served directly via
        // `wait_idempotent_open` without re-entering `handle_open`, DNS, or `ServerClientGuard`.
        let is_fresh_nonce = {
            let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
            rc.check_and_insert(replay_key, now_ms)
        };
        if !is_fresh_nonce {
            if fpreq.op == FP_OP_OPEN
                && let Some(existing) = self.find_idempotent_session(&OpenIdKey::new(
                    &matched_cred.client_id,
                    &matched_cred.secret,
                    fpreq.sid,
                ))
            {
                let (http_code, http_reason, resp_env) =
                    wait_idempotent_open(&existing, fpreq.sid, stop).await;
                return write_fp_response(
                    writer,
                    http_code,
                    http_reason,
                    &resp_env,
                    is_head,
                    keep_alive,
                    stop,
                )
                .await
                .is_ok()
                    && keep_alive;
            }
            let eresp = FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, [0u8; 16], 0);
            return write_fp_response(
                writer,
                401,
                "Unauthorized",
                &eresp,
                is_head,
                keep_alive,
                stop,
            )
            .await
            .is_ok()
                && keep_alive;
        }

        if is_head && fpreq.max_down_bytes as usize > FP_HEAD_MAX_DOWN_BYTES {
            fpreq.max_down_bytes = FP_HEAD_MAX_DOWN_BYTES as u32;
        }

        let (http_code, http_reason, resp_env) = match fpreq.op {
            FP_OP_OPEN => {
                let client_ip = resolve_effective_client_ip(&req, peer, &cfg);
                self.handle_open(&cfg, &matched_cred, &client_ip, &fpreq, stop)
                    .await
            }
            FP_OP_UP => self.handle_up(&matched_cred, &fpreq, stop).await,
            FP_OP_DOWN => self.handle_down(&matched_cred, &fpreq, stop).await,
            FP_OP_CLOSE => self.handle_close(&matched_cred, &fpreq),
            _ => (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, fpreq.sid, 0),
            ),
        };

        write_fp_response(
            writer,
            http_code,
            http_reason,
            &resp_env,
            is_head,
            keep_alive,
            stop,
        )
        .await
        .is_ok()
            && keep_alive
    }

    async fn handle_open(
        self: &Arc<Self>,
        cfg: &Arc<RuntimeConfig>,
        cred: &FpCredential,
        client_ip: &str,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        if sid_is_zero(&req.sid) || req.payload.is_empty() {
            return (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
            );
        }

        // Parse payload: (1) VLESS v0 header (TCP/UDP only), (2) udp://host:port, (3) host:port.
        let mut vless_framed = false;
        let mut is_udp = false;
        let mut vless_owner: Option<Uuid> = None;
        let mut initial_up: &[u8] = &[];

        let target: TargetAddr = if req.payload[0] == 0x00 && req.payload.len() >= 22 {
            match parse_vless_header(req.payload, &cfg.vless_clients) {
                Ok(vreq) if vreq.command == VLESS_CMD_TCP || vreq.command == VLESS_CMD_UDP => {
                    if let Some(ou) = cred.owner_uuid
                        && vreq.client_uuid != ou
                    {
                        return (
                            403,
                            "Forbidden",
                            FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                        );
                    }
                    vless_framed = true;
                    is_udp = vreq.command == VLESS_CMD_UDP;
                    vless_owner = Some(vreq.client_uuid);
                    initial_up = &req.payload[vreq.header_len..];
                    vreq.target
                }
                _ => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        } else if req.payload.len() > 6 && req.payload[..6].eq_ignore_ascii_case(b"udp://") {
            is_udp = true;
            match parse_host_port_payload(&req.payload[6..]) {
                Some(t) => t,
                None => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        } else {
            match parse_host_port_payload(req.payload) {
                Some(t) => t,
                None => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            }
        };

        // Reject QUIC (UDP/443) so clients fall back to TCP/443.
        if is_udp && target.port() == 443 {
            return (
                403,
                "Forbidden",
                FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
            );
        }

        // Check destination ACL & resolve targets with bounded timeout and shutdown cancellation
        // before allocating session/guard resources.
        let resolve_res = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                );
            }
            r = timeout(
                FP_DIAL_TIMEOUT,
                resolve_and_check_targets_with_options(
                    &target,
                    (!is_udp && !initial_up.is_empty()).then_some(initial_up),
                    cfg.acl,
                    cfg.skip_dns_acl,
                    &cfg.resolve_opts,
                ),
            ) => r,
        };
        let dial_targets = match resolve_res {
            Ok(Ok(t)) => t,
            Ok(Err(ResolveAclError::Blocked)) => {
                return (
                    403,
                    "Forbidden",
                    FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                );
            }
            Ok(Err(ResolveAclError::ResolveFailed)) | Err(_) => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                );
            }
        };

        let guard_client_id = if let Some(ou) = cred.owner_uuid {
            ou.hyphenated().to_string()
        } else if let Some(vu) = vless_owner {
            vu.hyphenated().to_string()
        } else {
            canonicalize_fp_client_id(&cred.client_id)
        };

        let okey = OpenIdKey::new(&cred.client_id, &cred.secret, req.sid);

        // Fast idempotency check before acquiring a new ClientGuard lease.
        if let Some(existing) = self.find_idempotent_session(&okey) {
            return wait_idempotent_open(&existing, req.sid, stop).await;
        }

        let cred_guard_client_id = (cred.owner_uuid.is_none() && vless_owner.is_some())
            .then(|| canonicalize_fp_client_id(&cred.client_id))
            .filter(|cid| cid != &guard_client_id);

        // Re-check live credentials before acquiring a ClientGuard lease so a stale in-flight
        // request after async DNS cannot evict an active rotated user slot (e.g. `max_ips = 1`).
        {
            let cur_cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
            if !cur_cfg.is_session_authorized(
                &cred.client_id,
                &cred.secret,
                vless_owner,
                &guard_client_id,
                cred_guard_client_id.as_deref(),
            ) {
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
        }

        // Acquire ServerClientGuard lease(s) atomically (outside table lock!).
        // When an unowned FP credential tunnels a VLESS user, `acquire_pair` validates BOTH
        // records under a single lock before any eviction so a blocked/cooldown VLESS user
        // cannot evict legitimate users sharing the FP credential (and vice versa).
        let lease = if let Some(ref cid) = cred_guard_client_id {
            match self
                .guard
                .acquire_pair(&guard_client_id, cid, client_ip, ConnKind::Web)
            {
                Ok((primary, extra_cred)) => SessionLeases {
                    primary,
                    extra_cred: Some(extra_cred),
                },
                Err(_) => {
                    return (
                        429,
                        "Too Many Requests",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }
            }
        } else {
            match self
                .guard
                .acquire(&guard_client_id, client_ip, ConnKind::Web)
            {
                Ok(primary) => SessionLeases {
                    primary,
                    extra_cred: None,
                },
                Err(_) => {
                    return (
                        429,
                        "Too Many Requests",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }
            }
        };

        // Insert dialing session atomically under `table -> config` lock order
        // (preventing stale-config TOCTOU against concurrent `reload_config`).
        let (sess, existing_instead) = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let cur_cfg = self
                .config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if !cur_cfg.is_session_authorized(
                &cred.client_id,
                &cred.secret,
                vless_owner,
                &guard_client_id,
                cred_guard_client_id.as_deref(),
            ) {
                drop(tbl);
                drop(lease);
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
            if let Some(&existing_sid) = tbl.open_index.get(&okey)
                && let Some(existing) = tbl.sessions.get(&existing_sid).cloned()
            {
                drop(tbl);
                drop(lease);
                (None, Some(existing))
            } else if tbl.sessions.len() >= cur_cfg.max_sessions {
                drop(tbl);
                drop(lease);
                return (
                    503,
                    "Service Unavailable",
                    FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                );
            } else {
                // Generate unique non-zero server-assigned sid.
                let mut assigned_sid = [0u8; 16];
                let mut sid_ok = false;
                for _ in 0..8 {
                    if let Ok(candidate) = random_nonzero_sid()
                        && !tbl.sessions.contains_key(&candidate)
                    {
                        assigned_sid = candidate;
                        sid_ok = true;
                        break;
                    }
                }
                if !sid_ok {
                    drop(tbl);
                    drop(lease);
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }

                // If VLESS-framed, reserve 2 bytes for `[0x00, 0x00]` downlink header now.
                if vless_framed && !self.budget.try_reserve(2) {
                    drop(tbl);
                    drop(lease);
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                    );
                }

                let mut st = FpSessionState::new(Some(lease));
                if vless_framed {
                    st.unacked_down.extend([0x00, 0x00]);
                    st.generated_down = 2;
                    st.reserved_bytes = 2;
                }
                let sess = Arc::new(FpSession {
                    sid: assigned_sid,
                    open_id: req.sid,
                    owner_id_lower: cred.client_id.to_ascii_lowercase(),
                    owner_secret: cred.secret.clone(),
                    vless_owner,
                    is_udp,
                    idle_timeout: cur_cfg.idle_timeout,
                    guard_client_id: guard_client_id.clone(),
                    cred_guard_client_id,
                    up_lock: tokio::sync::Mutex::new(()),
                    tx: tokio::sync::Mutex::new(None),
                    state: Mutex::new(st),
                    notify: Notify::new(),
                    cancel: CancellationToken::new(),
                    budget: Arc::clone(&self.budget),
                });
                tbl.sessions.insert(assigned_sid, Arc::clone(&sess));
                tbl.open_index.insert(okey.clone(), assigned_sid);
                (Some(sess), None)
            }
        };

        if let Some(existing) = existing_instead {
            return wait_idempotent_open(&existing, req.sid, stop).await;
        }
        let sess = sess.unwrap();

        // Build combined cancellation token for dial & initial write (server stop | session cancel | guard lease cancel).
        let dial_stop = CancellationToken::new();
        let lease_cancel = sess.lease_cancel_watch();
        let dial_watcher = {
            let ds = dial_stop.clone();
            let ss = stop.clone();
            let sc = sess.cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = ss.cancelled() => ds.cancel(),
                    _ = sc.cancelled() => ds.cancel(),
                    _ = lease_cancel.cancelled() => ds.cancel(),
                    _ = ds.cancelled() => {}
                }
            })
        };

        // Dial target outside any lock.
        let dial_deadline = TokioInstant::now() + FP_DIAL_TIMEOUT;
        enum Dialed {
            Tcp(ProxyStream),
            Udp(Arc<dyn PacketStream>, TargetAddr),
        }
        let dialed = if is_udp {
            dial_udp_targets(&*self.outbound, &dial_targets, dial_deadline, &dial_stop)
                .await
                .map(|(pkt, addr)| Dialed::Udp(Arc::from(pkt), addr))
        } else {
            dial_tcp_targets(&*self.outbound, &dial_targets, dial_deadline, &dial_stop)
                .await
                .map(Dialed::Tcp)
        };

        let Some(dialed) = dialed else {
            dial_stop.cancel();
            dial_watcher.abort();
            let revoked = self.is_session_revoked(&sess);
            self.remove_session_if_present(&sess);
            if revoked {
                return (
                    401,
                    "Unauthorized",
                    FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                );
            }
            return (
                502,
                "Bad Gateway",
                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
            );
        };

        // Post-dial revocation check BEFORE sending any initial_up bytes.
        if self.is_session_revoked(&sess) || dial_stop.is_cancelled() {
            dial_stop.cancel();
            dial_watcher.abort();
            self.remove_session_if_present(&sess);
            return (
                401,
                "Unauthorized",
                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
            );
        }

        // Split upstream transport and send optional VLESS initial_up.
        match dialed {
            Dialed::Tcp(stream) => {
                let (mut rh, mut wh) = tokio::io::split(stream);
                if !initial_up.is_empty() {
                    let write_res = tokio::select! {
                        biased;
                        _ = dial_stop.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                        r = timeout(FP_WRITE_TIMEOUT, async {
                            wh.write_all(initial_up).await?;
                            wh.flush().await
                        }) => match r {
                            Ok(inner) => inner,
                            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "initial write timeout")),
                        },
                    };
                    if write_res.is_err() {
                        dial_stop.cancel();
                        dial_watcher.abort();
                        let revoked = self.is_session_revoked(&sess);
                        self.remove_session_if_present(&sess);
                        return if revoked {
                            (
                                401,
                                "Unauthorized",
                                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                            )
                        } else {
                            (
                                502,
                                "Bad Gateway",
                                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                            )
                        };
                    }
                }
                dial_stop.cancel();
                dial_watcher.abort();

                // Final atomic publish check under table lock.
                if !self.publish_session(&sess, FpUpstreamWriter::Tcp(wh)).await {
                    let revoked = self.is_session_revoked(&sess);
                    self.remove_session_if_present(&sess);
                    return if revoked {
                        (
                            401,
                            "Unauthorized",
                            FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                        )
                    } else {
                        (
                            502,
                            "Bad Gateway",
                            FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                        )
                    };
                }

                if !initial_up.is_empty() {
                    sess.record_lease_activity(&self.guard, initial_up.len() as u64, 0);
                }

                // Spawn background TCP reader task.
                let srv = Arc::clone(self);
                let rsess = Arc::clone(&sess);
                let rstop = stop.clone();
                tokio::spawn(async move {
                    srv.run_tcp_reader(rsess, &mut rh, rstop).await;
                });
            }
            Dialed::Udp(pkt_stream, udp_target) => {
                if !initial_up.is_empty() {
                    let urc = self
                        .udp_feed_and_send(&sess, &pkt_stream, &udp_target, initial_up, &dial_stop)
                        .await;
                    if urc != UdpSendOutcome::Ok {
                        dial_stop.cancel();
                        dial_watcher.abort();
                        let revoked = self.is_session_revoked(&sess);
                        self.remove_session_if_present(&sess);
                        return if revoked {
                            (
                                401,
                                "Unauthorized",
                                FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                            )
                        } else if matches!(urc, UdpSendOutcome::ResourceLimit { .. }) {
                            (
                                503,
                                "Service Unavailable",
                                FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, req.sid, 0),
                            )
                        } else {
                            (
                                502,
                                "Bad Gateway",
                                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                            )
                        };
                    }
                }
                dial_stop.cancel();
                dial_watcher.abort();

                let writer = FpUpstreamWriter::Udp {
                    stream: Arc::clone(&pkt_stream),
                    target: udp_target,
                };
                if !self.publish_session(&sess, writer).await {
                    let revoked = self.is_session_revoked(&sess);
                    self.remove_session_if_present(&sess);
                    return if revoked {
                        (
                            401,
                            "Unauthorized",
                            FpResponseEnvelope::error(FP_STATUS_UNAUTHORIZED, 0, req.sid, 0),
                        )
                    } else {
                        (
                            502,
                            "Bad Gateway",
                            FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req.sid, 0),
                        )
                    };
                }

                if !initial_up.is_empty() {
                    sess.record_lease_activity(&self.guard, initial_up.len() as u64, 0);
                }

                // Spawn background UDP reader task.
                let srv = Arc::clone(self);
                let rsess = Arc::clone(&sess);
                let rstop = stop.clone();
                tokio::spawn(async move {
                    srv.run_udp_reader(rsess, pkt_stream, rstop).await;
                });
            }
        }

        (
            200,
            "OK",
            FpResponseEnvelope {
                status: FP_STATUS_OK,
                flags: 0,
                sid: sess.sid,
                acked_up_offset: 0,
                down_offset_start: 0,
                down_offset_end: 0,
                target_eof_offset: 0,
                payload: Vec::new(),
            },
        )
    }

    async fn publish_session(&self, sess: &Arc<FpSession>, writer: FpUpstreamWriter) -> bool {
        {
            let mut tx = sess.tx.lock().await;
            *tx = Some(writer);
        }
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let cur_cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed
            || !cur_cfg.is_session_authorized(
                &sess.owner_id_lower,
                &sess.owner_secret,
                sess.vless_owner,
                &sess.guard_client_id,
                sess.cred_guard_client_id.as_deref(),
            )
            || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
        {
            return false;
        }
        st.dialing = false;
        st.active = true;
        st.last_active = Instant::now();
        drop(st);
        drop(tbl);
        sess.notify.notify_waiters();
        true
    }

    fn is_session_revoked(&self, sess: &FpSession) -> bool {
        let _tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let cur_cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cur_cfg.is_session_authorized(
            &sess.owner_id_lower,
            &sess.owner_secret,
            sess.vless_owner,
            &sess.guard_client_id,
            sess.cred_guard_client_id.as_deref(),
        ) {
            return true;
        }
        let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
    }

    fn find_idempotent_session(&self, okey: &OpenIdKey) -> Option<Arc<FpSession>> {
        let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let sid = tbl.open_index.get(okey)?;
        tbl.sessions.get(sid).cloned()
    }

    fn lookup_active_session(
        &self,
        sid: &[u8; 16],
        cred: &FpCredential,
    ) -> Result<Arc<FpSession>, (u16, &'static str, u8)> {
        let sess = {
            let tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            tbl.sessions.get(sid).cloned()
        };
        let Some(sess) = sess else {
            return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
        };
        {
            let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
            }
        }
        if !sess.owner_matches(&cred.client_id, &cred.secret) {
            return Err((403, "Forbidden", FP_STATUS_FORBIDDEN));
        }
        if sess.is_lease_cancelled() {
            self.remove_session_if_present(&sess);
            return Err((410, "Gone", FP_STATUS_UNKNOWN_SESSION));
        }
        Ok(sess)
    }

    async fn handle_up(
        self: &Arc<Self>,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let sess = match self.lookup_active_session(&req.sid, cred) {
            Ok(s) => s,
            Err((code, reason, status)) => {
                let flags = if status == FP_STATUS_UNKNOWN_SESSION {
                    FP_RESP_FLAG_SESSION_CLOSED
                } else {
                    0
                };
                return (
                    code,
                    reason,
                    FpResponseEnvelope::error(status, flags, req.sid, 0),
                );
            }
        };

        let Some(end_off) = req.up_offset.checked_add(req.payload.len() as u64) else {
            return (
                400,
                "Bad Request",
                FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
            );
        };

        // Serialize uplink operations per session without blocking DOWN or table locks.
        let _up_guard = sess.up_lock.lock().await;

        let (to_write, ooo_only_acked, base_up_off, popped_pending, deferred_ooo) = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            if st.leases.as_ref().is_some_and(SessionLeases::is_cancelled) {
                drop(st);
                self.remove_session_if_present(&sess);
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            st.last_active = Instant::now();

            // Validate & apply downlink ACK.
            let freed_ack = match apply_ack_down_locked(&mut st, req.ack_down_offset) {
                Ok(n) => n,
                Err(()) => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            };
            if freed_ack > 0 {
                self.budget.release(freed_ack);
                sess.notify.notify_waiters();
            }

            // Validate EOF flag & conflicting offsets (reject EOF before already-acked or pending data).
            if (req.flags & FP_REQ_FLAG_EOF) != 0 {
                let exceeds_pending = st
                    .pending_up
                    .iter()
                    .any(|(&k, v)| k.saturating_add(v.len() as u64) > end_off);
                if (st.client_eof_rcvd && st.client_eof_offset != end_off)
                    || end_off < st.next_up_offset
                    || exceeds_pending
                {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
                st.client_eof_rcvd = true;
                st.client_eof_offset = end_off;
            } else if st.client_eof_rcvd && end_off > st.client_eof_offset {
                return (
                    400,
                    "Bad Request",
                    FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                );
            }

            // Deduplicate already-acked prefix (compare in u64 before casting for 32-bit MIPS safety).
            let mut up_off = req.up_offset;
            let mut payload = req.payload;
            if up_off < st.next_up_offset {
                let overlap_u64 = st.next_up_offset - up_off;
                if overlap_u64 >= payload.len() as u64 {
                    payload = &[];
                } else {
                    payload = &payload[overlap_u64 as usize..];
                }
                up_off = st.next_up_offset;
            }

            let base_off = st.next_up_offset;
            let has_ready_pending = st.pending_up.keys().next().is_some_and(|&k| k <= base_off);

            // Pure out-of-order uplink segment (no ready prefix at `next_up_offset`) -> store in pending_up.
            if !has_ready_pending && up_off > base_off && !payload.is_empty() {
                if !st.pending_up.contains_key(&up_off) {
                    let plen = payload.len();
                    if st.pending_up.len() >= FP_MAX_PENDING_UP
                        || st.used_sess_bytes().saturating_add(plen) > FP_MAX_SESS_BUF
                        || !self.budget.try_reserve(plen)
                    {
                        let acked = st.next_up_offset;
                        return (
                            429,
                            "Too Many Requests",
                            FpResponseEnvelope::error(FP_STATUS_BACKPRESSURE, 0, req.sid, acked),
                        );
                    }
                    st.pending_up.insert(up_off, payload.to_vec());
                    st.pending_up_bytes += plen;
                    st.reserved_bytes += plen;
                }
                (Vec::new(), Some(base_off), base_off, Vec::new(), None)
            } else if (up_off == base_off && !payload.is_empty()) || has_ready_pending {
                // Assemble contiguous chunks starting at `base_off`, splicing `payload` in-place
                // if `up_off <= cursor` (so a chunk completing a restored pending_up segment never
                // deadlocks or needs extra pending_up budget). Preserve the exact popped
                // `(offset, bytes)` entries so `WriteOutcome::ResourceLimit` can restore every
                // unconsumed previously-accepted OOO byte even when `payload` overlapped it.
                let mut assembled = Vec::with_capacity(payload.len() + st.pending_up_bytes);
                let mut cursor = base_off;
                let mut freed_pending = 0usize;
                let mut payload_consumed = payload.is_empty();
                let mut popped_pending: Vec<(u64, Vec<u8>)> = Vec::new();

                loop {
                    if !payload_consumed && up_off <= cursor {
                        let p_end_off = up_off.saturating_add(payload.len() as u64);
                        if p_end_off > cursor {
                            let skip = (cursor - up_off) as usize;
                            assembled.extend_from_slice(&payload[skip..]);
                            cursor = p_end_off;
                        }
                        payload_consumed = true;
                        continue;
                    }
                    let next_key = st.pending_up.keys().next().copied();
                    let Some(k) = next_key else {
                        break;
                    };
                    if k > cursor {
                        break;
                    }
                    let chunk = st.pending_up.remove(&k).unwrap();
                    let clen = chunk.len();
                    st.pending_up_bytes -= clen;
                    st.reserved_bytes -= clen;
                    freed_pending += clen;

                    let chunk_end = k.saturating_add(clen as u64);
                    if chunk_end > cursor {
                        let skip = (cursor - k) as usize;
                        assembled.extend_from_slice(&chunk[skip..]);
                        cursor = chunk_end;
                    }
                    popped_pending.push((k, chunk));
                }
                if freed_pending > 0 {
                    self.budget.release(freed_pending);
                    sess.notify.notify_waiters();
                }
                let deferred_ooo = (!payload_consumed).then_some((up_off, payload));
                (assembled, None, base_off, popped_pending, deferred_ooo)
            } else {
                (Vec::new(), None, base_off, Vec::new(), None)
            }
        };

        if let Some(acked) = ooo_only_acked {
            return (
                200,
                "OK",
                FpResponseEnvelope {
                    status: FP_STATUS_OK,
                    flags: 0,
                    sid: sess.sid,
                    acked_up_offset: acked,
                    down_offset_start: 0,
                    down_offset_end: 0,
                    target_eof_offset: 0,
                    payload: Vec::new(),
                },
            );
        }

        // Transmit contiguous uplink bytes outside state lock.
        if !to_write.is_empty() {
            let write_stop = CancellationToken::new();
            let write_watcher = {
                let ws = write_stop.clone();
                let sc = sess.cancel.clone();
                let ss = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = sc.cancelled() => ws.cancel(),
                        _ = ss.cancelled() => ws.cancel(),
                        _ = ws.cancelled() => {}
                    }
                })
            };

            let write_outcome = {
                let mut tx_guard = sess.tx.lock().await;
                match tx_guard.as_mut() {
                    None => WriteOutcome::Reset,
                    Some(FpUpstreamWriter::Tcp(wh)) => {
                        let res = tokio::select! {
                            biased;
                            _ = write_stop.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                            r = timeout(FP_WRITE_TIMEOUT, async {
                                wh.write_all(&to_write).await?;
                                wh.flush().await
                            }) => match r {
                                Ok(inner) => inner,
                                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout")),
                            },
                        };
                        if res.is_ok() {
                            WriteOutcome::Ok
                        } else {
                            WriteOutcome::Reset
                        }
                    }
                    Some(FpUpstreamWriter::Udp { stream, target }) => {
                        let stream = Arc::clone(stream);
                        let target = target.clone();
                        drop(tx_guard);
                        match self
                            .udp_feed_and_send(&sess, &stream, &target, &to_write, &write_stop)
                            .await
                        {
                            UdpSendOutcome::Ok => WriteOutcome::Ok,
                            UdpSendOutcome::ResourceLimit { consumed } => {
                                WriteOutcome::ResourceLimit { consumed }
                            }
                            UdpSendOutcome::Fatal => WriteOutcome::Reset,
                        }
                    }
                }
            };
            write_stop.cancel();
            write_watcher.abort();

            match write_outcome {
                WriteOutcome::Ok => {
                    let deferred_bp_acked = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.next_up_offset += to_write.len() as u64;
                        if let Some((ooo_off, ooo_payload)) = deferred_ooo
                            && ooo_off > st.next_up_offset
                            && !ooo_payload.is_empty()
                            && !st.pending_up.contains_key(&ooo_off)
                        {
                            let plen = ooo_payload.len();
                            if st.pending_up.len() >= FP_MAX_PENDING_UP
                                || st.used_sess_bytes().saturating_add(plen) > FP_MAX_SESS_BUF
                                || !self.budget.try_reserve(plen)
                            {
                                Some(st.next_up_offset)
                            } else {
                                st.pending_up.insert(ooo_off, ooo_payload.to_vec());
                                st.pending_up_bytes += plen;
                                st.reserved_bytes += plen;
                                None
                            }
                        } else {
                            None
                        }
                    };
                    sess.record_lease_activity(&self.guard, to_write.len() as u64, 0);
                    if let Some(acked) = deferred_bp_acked {
                        return (
                            429,
                            "Too Many Requests",
                            FpResponseEnvelope::error(FP_STATUS_BACKPRESSURE, 0, req.sid, acked),
                        );
                    }
                }
                WriteOutcome::ResourceLimit { consumed } => {
                    let mut reset_resp: Option<FpResponseEnvelope> = None;
                    let acked = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.next_up_offset = st.next_up_offset.saturating_add(consumed as u64);
                        // Restore every unconsumed suffix strictly from `popped_pending` beyond
                        // `base_up_off + consumed`, preserving 100% of previously-accepted OOO
                        // bytes even if the rejected 503 request overlapped them, without retaining
                        // any unaccepted bytes from the 503 request itself.
                        let mut restore_cursor = base_up_off.saturating_add(consumed as u64);
                        let mut to_restore: Vec<(u64, Vec<u8>)> = Vec::new();
                        for (k, chunk) in popped_pending {
                            let end = k.saturating_add(chunk.len() as u64);
                            if end <= restore_cursor {
                                continue;
                            }
                            if k >= restore_cursor {
                                to_restore.push((k, chunk));
                            } else {
                                let skip = (restore_cursor - k) as usize;
                                to_restore.push((restore_cursor, chunk[skip..].to_vec()));
                            }
                            restore_cursor = end;
                        }
                        if !to_restore.is_empty() {
                            let total_rlen: usize = to_restore.iter().map(|(_, v)| v.len()).sum();
                            if st.pending_up.len().saturating_add(to_restore.len())
                                <= FP_MAX_PENDING_UP
                                && st.used_sess_bytes().saturating_add(total_rlen)
                                    <= FP_MAX_SESS_BUF
                                && self.budget.try_reserve(total_rlen)
                            {
                                for (off, bytes) in to_restore {
                                    let rlen = bytes.len();
                                    st.pending_up.insert(off, bytes);
                                    st.pending_up_bytes += rlen;
                                    st.reserved_bytes += rlen;
                                }
                            } else {
                                // Cannot preserve previously accepted OOO bytes under concurrent budget
                                // pressure -> reset session instead of silently corrupting the stream.
                                st.target_reset = true;
                                reset_resp = Some(build_down_slice_locked(
                                    &mut st,
                                    sess.sid,
                                    req.want_down_offset,
                                    req.max_down_bytes,
                                ));
                            }
                        }
                        st.next_up_offset
                    };
                    if consumed > 0 {
                        sess.record_lease_activity(&self.guard, consumed as u64, 0);
                    }
                    if let Some(resp) = reset_resp {
                        sess.notify.notify_waiters();
                        return (200, "OK", resp);
                    }
                    return (
                        503,
                        "Service Unavailable",
                        FpResponseEnvelope::error(FP_STATUS_RESOURCE_LIMIT, 0, sess.sid, acked),
                    );
                }
                WriteOutcome::Reset => {
                    let resp = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            return (
                                410,
                                "Gone",
                                FpResponseEnvelope::error(
                                    FP_STATUS_UNKNOWN_SESSION,
                                    FP_RESP_FLAG_SESSION_CLOSED,
                                    req.sid,
                                    0,
                                ),
                            );
                        }
                        st.target_reset = true;
                        build_down_slice_locked(
                            &mut st,
                            sess.sid,
                            req.want_down_offset,
                            req.max_down_bytes,
                        )
                    };
                    sess.notify.notify_waiters();
                    return (200, "OK", resp);
                }
            }
        }

        // Check client half-close (EOF reached).
        let need_half_close = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            if st.client_eof_rcvd
                && !st.client_half_closed
                && st.next_up_offset == st.client_eof_offset
            {
                st.client_half_closed = true;
                !sess.is_udp
            } else {
                false
            }
        };
        if need_half_close {
            let (sd_stop, _sd_guard) = link_cancellation(sess.cancel.clone(), stop.clone());
            let mut tx_guard = sess.tx.lock().await;
            if let Some(FpUpstreamWriter::Tcp(wh)) = tx_guard.as_mut() {
                let _ = cancel_or_timeout(Duration::from_secs(2), &sd_stop, wh.shutdown()).await;
            }
        }

        // Build piggybacked downlink slice (non-waiting).
        let resp = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            build_down_slice_locked(&mut st, sess.sid, req.want_down_offset, req.max_down_bytes)
        };
        (200, "OK", resp)
    }

    async fn handle_down(
        self: &Arc<Self>,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
        stop: &CancellationToken,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let sess = match self.lookup_active_session(&req.sid, cred) {
            Ok(s) => s,
            Err((code, reason, status)) => {
                let flags = if status == FP_STATUS_UNKNOWN_SESSION {
                    FP_RESP_FLAG_SESSION_CLOSED
                } else {
                    0
                };
                return (
                    code,
                    reason,
                    FpResponseEnvelope::error(status, flags, req.sid, 0),
                );
            }
        };

        // Apply ACK and check whether we already have data to return immediately.
        let (want, need_wait) = {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.active || st.closed {
                return (
                    410,
                    "Gone",
                    FpResponseEnvelope::error(
                        FP_STATUS_UNKNOWN_SESSION,
                        FP_RESP_FLAG_SESSION_CLOSED,
                        req.sid,
                        0,
                    ),
                );
            }
            st.last_active = Instant::now();
            let freed_ack = match apply_ack_down_locked(&mut st, req.ack_down_offset) {
                Ok(n) => n,
                Err(()) => {
                    return (
                        400,
                        "Bad Request",
                        FpResponseEnvelope::error(FP_STATUS_BAD_REQUEST, 0, req.sid, 0),
                    );
                }
            };
            if freed_ack > 0 {
                self.budget.release(freed_ack);
                sess.notify.notify_waiters();
            }
            let want = req.want_down_offset.max(st.base_acked_down);
            let wait =
                st.generated_down <= want && !st.target_eof && !st.target_reset && !st.closed;
            if !wait {
                let resp = build_down_slice_locked(&mut st, sess.sid, want, req.max_down_bytes);
                return (200, "OK", resp);
            }
            (want, true)
        };

        if need_wait {
            let deadline = TokioInstant::now() + FP_DOWN_WAIT_TIMEOUT;
            loop {
                let notified = sess.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                {
                    let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.closed
                        || st.target_eof
                        || st.target_reset
                        || st.generated_down > want
                        || st.leases.as_ref().is_some_and(SessionLeases::is_cancelled)
                    {
                        break;
                    }
                }

                let now = TokioInstant::now();
                if now >= deadline {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = sess.cancel.cancelled() => break,
                    _ = notified => {}
                    _ = tokio::time::sleep_until(deadline) => break,
                }
            }
        }

        if sess.is_lease_cancelled() {
            self.remove_session_if_present(&sess);
            return (
                410,
                "Gone",
                FpResponseEnvelope::error(
                    FP_STATUS_UNKNOWN_SESSION,
                    FP_RESP_FLAG_SESSION_CLOSED,
                    req.sid,
                    0,
                ),
            );
        }

        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return (
                410,
                "Gone",
                FpResponseEnvelope::error(
                    FP_STATUS_UNKNOWN_SESSION,
                    FP_RESP_FLAG_SESSION_CLOSED,
                    req.sid,
                    0,
                ),
            );
        }
        let resp = build_down_slice_locked(&mut st, sess.sid, want, req.max_down_bytes);
        (200, "OK", resp)
    }

    fn handle_close(
        &self,
        cred: &FpCredential,
        req: &FpRequestEnvelope<'_>,
    ) -> (u16, &'static str, FpResponseEnvelope) {
        let removed: Option<Arc<FpSession>> = {
            let mut tbl = self.table.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = tbl.sessions.get(&req.sid) {
                if !sess.owner_matches(&cred.client_id, &cred.secret) {
                    return (
                        403,
                        "Forbidden",
                        FpResponseEnvelope::error(FP_STATUS_FORBIDDEN, 0, req.sid, 0),
                    );
                }
                let s = tbl.sessions.remove(&req.sid).unwrap();
                let okey = OpenIdKey::new(&s.owner_id_lower, &s.owner_secret, s.open_id);
                if tbl.open_index.get(&okey) == Some(&s.sid) {
                    tbl.open_index.remove(&okey);
                }
                Some(s)
            } else {
                None
            }
        };

        if let Some(sess) = removed {
            let lease = sess.close_and_cleanup();
            drop(lease);
        }

        (
            200,
            "OK",
            FpResponseEnvelope {
                status: FP_STATUS_OK,
                flags: FP_RESP_FLAG_SESSION_CLOSED,
                sid: req.sid,
                acked_up_offset: 0,
                down_offset_start: 0,
                down_offset_end: 0,
                target_eof_offset: 0,
                payload: Vec::new(),
            },
        )
    }

    async fn udp_feed_and_send(
        &self,
        sess: &Arc<FpSession>,
        stream: &Arc<dyn PacketStream>,
        target: &TargetAddr,
        data: &[u8],
        cancel: &CancellationToken,
    ) -> UdpSendOutcome {
        if data.is_empty() {
            return UdpSendOutcome::Ok;
        }
        let deadline = TokioInstant::now() + FP_WRITE_TIMEOUT;
        let has_buffered = {
            let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return UdpSendOutcome::Fatal;
            }
            !st.udp_up_buf.is_empty()
        };

        // Fast path: send complete `[u16_be len][datagram]` frames directly without allocating.
        let mut pos = 0usize;
        if !has_buffered {
            while pos + 2 <= data.len() {
                let dlen = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                if pos + 2 + dlen > data.len() {
                    break;
                }
                if dlen > 0 {
                    if cancel.is_cancelled() {
                        return UdpSendOutcome::Fatal;
                    }
                    let pkt = &data[pos + 2..pos + 2 + dlen];
                    let res = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return UdpSendOutcome::Fatal,
                        r = tokio::time::timeout_at(deadline, stream.send_to(pkt, target)) => r,
                    };
                    match res {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) if is_fatal_udp_err(&e) => return UdpSendOutcome::Fatal,
                        Ok(Err(_)) => {}
                        Err(_) => return UdpSendOutcome::Fatal,
                    }
                }
                pos += 2 + dlen;
            }
            if pos == data.len() {
                return UdpSendOutcome::Ok;
            }
        }

        let rem = &data[pos..];
        // Append remainder to per-session `udp_up_buf` under session & global budgets.
        {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return UdpSendOutcome::Fatal;
            }
            if st.used_sess_bytes().saturating_add(rem.len()) > FP_MAX_SESS_BUF {
                return UdpSendOutcome::ResourceLimit { consumed: pos };
            }
            if !self.budget.try_reserve(rem.len()) {
                return UdpSendOutcome::ResourceLimit { consumed: pos };
            }
            st.udp_up_buf.extend_from_slice(rem);
            st.reserved_bytes += rem.len();
        }

        // Drain every complete datagram without holding state lock during send_to().
        loop {
            let next_pkt: Option<Vec<u8>> = {
                let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return UdpSendOutcome::Fatal;
                }
                if st.udp_up_buf.len() < 2 {
                    None
                } else {
                    let dlen = u16::from_be_bytes([st.udp_up_buf[0], st.udp_up_buf[1]]) as usize;
                    let frame_len = 2 + dlen;
                    if st.udp_up_buf.len() < frame_len {
                        None
                    } else {
                        let pkt = st.udp_up_buf[2..frame_len].to_vec();
                        st.udp_up_buf.drain(..frame_len);
                        st.reserved_bytes -= frame_len;
                        self.budget.release(frame_len);
                        if st.udp_up_buf.is_empty() {
                            st.udp_up_buf.shrink_to_fit();
                        }
                        Some(pkt)
                    }
                }
            };
            let Some(pkt) = next_pkt else {
                break;
            };
            if !pkt.is_empty() {
                if cancel.is_cancelled() {
                    return UdpSendOutcome::Fatal;
                }
                let res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return UdpSendOutcome::Fatal,
                    r = tokio::time::timeout_at(deadline, stream.send_to(&pkt, target)) => r,
                };
                match res {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) if is_fatal_udp_err(&e) => return UdpSendOutcome::Fatal,
                    Ok(Err(_)) => {}
                    Err(_) => return UdpSendOutcome::Fatal,
                }
            }
        }
        UdpSendOutcome::Ok
    }

    async fn run_tcp_reader<R: AsyncRead + Unpin>(
        self: Arc<Self>,
        sess: Arc<FpSession>,
        rh: &mut R,
        stop: CancellationToken,
    ) {
        let lease_cancel = sess.lease_cancel_watch();
        let mut buf = vec![0u8; 16 * 1024];

        loop {
            // Reserve buffer space BEFORE reading from upstream so TCP backpressure propagates naturally.
            let max_read = match self
                .wait_and_reserve_down_space(&sess, buf.len(), &stop, &lease_cancel)
                .await
            {
                Some(n) if n > 0 => n,
                _ => {
                    if lease_cancel.is_cancelled() {
                        self.remove_session_if_present(&sess);
                    }
                    return;
                }
            };

            let read_res = tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    self.budget.release(max_read);
                    return;
                }
                _ = sess.cancel.cancelled() => {
                    self.budget.release(max_read);
                    return;
                }
                _ = lease_cancel.cancelled() => {
                    self.budget.release(max_read);
                    self.remove_session_if_present(&sess);
                    return;
                }
                r = rh.read(&mut buf[..max_read]) => r,
            };

            match read_res {
                Ok(0) => {
                    self.budget.release(max_read);
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_eof = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
                Ok(n) => {
                    let unused = max_read - n;
                    if unused > 0 {
                        self.budget.release(unused);
                    }
                    let committed = {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.closed {
                            false
                        } else {
                            st.unacked_down.extend(&buf[..n]);
                            st.generated_down += n as u64;
                            st.reserved_bytes += n;
                            st.last_active = Instant::now();
                            true
                        }
                    };
                    if !committed {
                        self.budget.release(n);
                        return;
                    }
                    sess.record_lease_activity(&self.guard, 0, n as u64);
                    sess.notify.notify_waiters();
                }
                Err(_) => {
                    self.budget.release(max_read);
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_reset = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
            }
        }
    }

    async fn run_udp_reader(
        self: Arc<Self>,
        sess: Arc<FpSession>,
        pkt_stream: Arc<dyn PacketStream>,
        stop: CancellationToken,
    ) {
        let lease_cancel = sess.lease_cancel_watch();
        let mut buf = vec![0u8; 65_536];

        loop {
            let recv_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = sess.cancel.cancelled() => return,
                _ = lease_cancel.cancelled() => {
                    self.remove_session_if_present(&sess);
                    return;
                }
                r = pkt_stream.recv_from(&mut buf) => r,
            };

            let n = match recv_res {
                Ok((n, _src)) => n,
                Err(_) => {
                    {
                        let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.target_reset = true;
                        st.last_active = Instant::now();
                    }
                    sess.notify.notify_waiters();
                    return;
                }
            };
            if n == 0 || n > u16::MAX as usize {
                continue;
            }
            let framed_len = 2 + n;

            // Reserve exact framed length under session & global budgets (drop packet if budget full, UDP semantics).
            let committed = {
                let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return;
                }
                if st.used_sess_bytes().saturating_add(framed_len) <= FP_MAX_SESS_BUF
                    && self.budget.try_reserve(framed_len)
                {
                    let len_be = (n as u16).to_be_bytes();
                    st.unacked_down.extend(len_be);
                    st.unacked_down.extend(&buf[..n]);
                    st.generated_down += framed_len as u64;
                    st.reserved_bytes += framed_len;
                    st.last_active = Instant::now();
                    true
                } else {
                    false
                }
            };
            if committed {
                sess.record_lease_activity(&self.guard, 0, n as u64);
                sess.notify.notify_waiters();
            }
        }
    }

    async fn wait_and_reserve_down_space(
        &self,
        sess: &Arc<FpSession>,
        want: usize,
        stop: &CancellationToken,
        lease_cancel: &LeaseCancelWatch,
    ) -> Option<usize> {
        loop {
            let sess_notified = sess.notify.notified();
            tokio::pin!(sess_notified);
            sess_notified.as_mut().enable();

            let global_notified = self.budget.space_notify.notified();
            tokio::pin!(global_notified);
            global_notified.as_mut().enable();

            let avail_sess = {
                let st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return None;
                }
                FP_MAX_SESS_BUF.saturating_sub(st.used_sess_bytes())
            };

            if avail_sess > 0 {
                let take = self.budget.try_reserve_up_to(want.min(avail_sess));
                if take > 0 {
                    return Some(take);
                }
            }

            tokio::select! {
                biased;
                _ = stop.cancelled() => return None,
                _ = sess.cancel.cancelled() => return None,
                _ = lease_cancel.cancelled() => return None,
                _ = sess_notified => {}
                _ = global_notified => {}
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpSendOutcome {
    Ok,
    ResourceLimit { consumed: usize },
    Fatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteOutcome {
    Ok,
    ResourceLimit { consumed: usize },
    Reset,
}

fn is_fatal_udp_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
    )
}

async fn wait_idempotent_open(
    sess: &Arc<FpSession>,
    req_sid: [u8; 16],
    stop: &CancellationToken,
) -> (u16, &'static str, FpResponseEnvelope) {
    let deadline = TokioInstant::now() + FP_DIAL_TIMEOUT;
    loop {
        let notified = sess.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let mut st = sess.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.dialing {
                let cancelled = st.leases.as_ref().is_some_and(SessionLeases::is_cancelled);
                if st.active && !st.closed && !cancelled {
                    st.last_active = Instant::now();
                    return (
                        200,
                        "OK",
                        FpResponseEnvelope {
                            status: FP_STATUS_OK,
                            flags: 0,
                            sid: sess.sid,
                            acked_up_offset: 0,
                            down_offset_start: 0,
                            down_offset_end: 0,
                            target_eof_offset: 0,
                            payload: Vec::new(),
                        },
                    );
                }
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
        }

        let now = TokioInstant::now();
        if now >= deadline {
            return (
                502,
                "Bad Gateway",
                FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
            );
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
            _ = sess.cancel.cancelled() => {
                return (
                    502,
                    "Bad Gateway",
                    FpResponseEnvelope::error(FP_STATUS_DIAL_ERROR, 0, req_sid, 0),
                );
            }
            _ = notified => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

/// Apply `ack_down_offset` to `st`, returning bytes released from `GlobalBufBudget`.
/// Rejects `ack_down_offset > max_sent_down`.
fn apply_ack_down_locked(st: &mut FpSessionState, ack_down_offset: u64) -> Result<usize, ()> {
    if ack_down_offset > st.max_sent_down {
        return Err(());
    }
    if ack_down_offset <= st.base_acked_down {
        return Ok(0);
    }
    let delta = (ack_down_offset - st.base_acked_down) as usize;
    let drop_n = delta.min(st.unacked_down.len());
    st.unacked_down.drain(..drop_n);
    st.base_acked_down += drop_n as u64;
    st.reserved_bytes = st.reserved_bytes.saturating_sub(drop_n);
    Ok(drop_n)
}

fn build_down_slice_locked(
    st: &mut FpSessionState,
    sid: [u8; 16],
    want_off: u64,
    max_bytes: u32,
) -> FpResponseEnvelope {
    let start_off = want_off.clamp(st.base_acked_down, st.generated_down);
    let max_take = (max_bytes as usize).min(FP_MAX_RESP_PAYLOAD) as u64;
    let avail = st.generated_down.saturating_sub(start_off);
    let rel_start =
        usize::try_from(start_off - st.base_acked_down).unwrap_or(st.unacked_down.len());
    let buf_avail = st.unacked_down.len().saturating_sub(rel_start);
    let take = (avail.min(max_take) as usize).min(buf_avail);

    let mut payload = Vec::with_capacity(take);
    if take > 0 {
        let (s1, s2) = st.unacked_down.as_slices();
        if rel_start < s1.len() {
            let n1 = (s1.len() - rel_start).min(take);
            payload.extend_from_slice(&s1[rel_start..rel_start + n1]);
            if n1 < take {
                payload.extend_from_slice(&s2[..take - n1]);
            }
        } else {
            let rel2 = rel_start - s1.len();
            payload.extend_from_slice(&s2[rel2..rel2 + take]);
        }
    }

    let down_end = start_off + take as u64;
    if down_end > st.max_sent_down {
        st.max_sent_down = down_end;
    }

    let mut flags = 0u8;
    let mut target_eof_offset = 0u64;
    if st.target_eof {
        flags |= FP_RESP_FLAG_TARGET_EOF;
        target_eof_offset = st.generated_down;
    }
    if st.target_reset {
        flags |= FP_RESP_FLAG_TARGET_RESET;
    }
    if st.closed {
        flags |= FP_RESP_FLAG_SESSION_CLOSED;
    }

    FpResponseEnvelope {
        status: FP_STATUS_OK,
        flags,
        sid,
        acked_up_offset: st.next_up_offset,
        down_offset_start: start_off,
        down_offset_end: down_end,
        target_eof_offset,
        payload,
    }
}

fn verify_fp_auth(
    req: &ParsedHttpRequest,
    creds: &[FpCredential],
    raw_fp_bytes: &[u8],
    now_ms: i64,
) -> Option<(FpCredential, [u8; 32])> {
    let auth = req.fp_auth.as_deref()?;
    let mut parts = auth.split(':');
    let client_id = parts.next()?;
    let ts_str = parts.next()?;
    let nonce_hex = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if client_id.is_empty()
        || client_id.len() > FP_MAX_CLIENT_ID_LEN
        || nonce_hex.len() < FP_MIN_NONCE_LEN
        || nonce_hex.len() > FP_MAX_NONCE_LEN
        || sig_hex.len() != 64
    {
        return None;
    }
    let ts_ms = parse_strict_i64(ts_str)?;
    let diff = (now_ms as i128 - ts_ms as i128).abs();
    if diff > FP_AUTH_SKEW_MS {
        return None;
    }
    let got_sig_vec = hex::decode(sig_hex).ok()?;
    let got_sig: [u8; 32] = got_sig_vec.try_into().ok()?;
    let body_hash = Sha256::digest(raw_fp_bytes);

    let alt_path = if req.path.len() > 1 && req.path.ends_with('/') {
        Some(&req.path[..req.path.len() - 1])
    } else {
        None
    };

    let mut matched: Option<FpCredential> = None;
    for cred in creds {
        if !cred.client_id.eq_ignore_ascii_case(client_id) {
            continue;
        }
        let want1 = compute_fp_hmac_with_hash(
            &cred.secret,
            &req.method,
            &req.path,
            client_id,
            ts_str,
            nonce_hex,
            body_hash.as_slice(),
        );
        let mut ok = bool::from(got_sig.ct_eq(&want1));
        if !ok && let Some(ap) = alt_path {
            let want2 = compute_fp_hmac_with_hash(
                &cred.secret,
                &req.method,
                ap,
                client_id,
                ts_str,
                nonce_hex,
                body_hash.as_slice(),
            );
            ok = bool::from(got_sig.ct_eq(&want2));
        }
        if ok && matched.is_none() {
            matched = Some(cred.clone());
        }
    }
    let cred = matched?;
    let mut rk = Sha256::new();
    rk.update(cred.client_id.to_ascii_lowercase().as_bytes());
    rk.update([0u8]);
    rk.update(ts_str.as_bytes());
    rk.update([0u8]);
    rk.update(nonce_hex.as_bytes());
    rk.update([0u8]);
    rk.update(got_sig);
    let replay_key: [u8; 32] = rk.finalize().into();
    Some((cred, replay_key))
}

fn is_trusted_proxy_ip(ip: IpAddr, trusted: &[IpAddr]) -> bool {
    let norm = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    trusted.iter().any(|&tp| match (tp, norm) {
        (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
        (a, b) => a == b,
    })
}

fn precheck_fp_auth_head(head: &ParsedHttpHead, creds: &[FpCredential], now_ms: i64) -> bool {
    let Some(auth) = head.fp_auth.as_deref() else {
        return false;
    };
    let mut parts = auth.split(':');
    let (Some(client_id), Some(ts_str), Some(nonce_hex), Some(sig_hex), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if client_id.is_empty()
        || client_id.len() > FP_MAX_CLIENT_ID_LEN
        || nonce_hex.len() < FP_MIN_NONCE_LEN
        || nonce_hex.len() > FP_MAX_NONCE_LEN
        || sig_hex.len() != 64
        || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let Some(ts_ms) = parse_strict_i64(ts_str) else {
        return false;
    };
    if (now_ms as i128 - ts_ms as i128).abs() > FP_AUTH_SKEW_MS {
        return false;
    }
    creds
        .iter()
        .any(|c| c.client_id.eq_ignore_ascii_case(client_id))
}

fn resolve_effective_client_ip(
    req: &ParsedHttpRequest,
    peer: SocketAddr,
    cfg: &RuntimeConfig,
) -> String {
    let peer_ip = match peer.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    if !is_trusted_proxy_ip(peer_ip, &cfg.trusted_proxies) {
        return peer_ip.to_string();
    }
    if cfg.trust_cf_connecting_ip
        && let Some(cf) = req.cf_connecting_ip.as_deref()
        && let Some(ip) = parse_client_ip(cf)
    {
        return ip.to_string();
    }
    if let Some(xff) = req.x_forwarded_for.as_deref() {
        // Walk right-to-left skipping trusted proxies to find the first untrusted client IP.
        for item in xff.rsplit(',') {
            let Some(ip) = parse_client_ip(item) else {
                break;
            };
            let norm = match ip {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                IpAddr::V4(v4) => IpAddr::V4(v4),
            };
            if !is_trusted_proxy_ip(norm, &cfg.trusted_proxies) {
                return norm.to_string();
            }
        }
    }
    peer_ip.to_string()
}

struct ParsedHttpHead {
    method: String,
    path: String,
    query: String,
    keep_alive: bool,
    fp_version: Option<String>,
    fp_auth: Option<String>,
    fp_data_raw: String,
    content_length: Option<usize>,
    chunked: bool,
    has_body_carrier: bool,
    x_forwarded_for: Option<String>,
    cf_connecting_ip: Option<String>,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    keep_alive: bool,
    fp_auth: Option<String>,
    fp_data_raw: String,
    has_body_carrier: bool,
    x_forwarded_for: Option<String>,
    cf_connecting_ip: Option<String>,
}

enum HttpParseError {
    BadRequest,
    UriTooLong,
    PayloadTooLarge,
    Io,
}

async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ParsedHttpHead>, HttpParseError> {
    let raw_line = match read_bounded_line(reader, FP_MAX_REQUEST_LINE_BYTES).await {
        Ok(Some(l)) => l,
        Ok(None) => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(HttpParseError::UriTooLong),
        Err(_) => return Err(HttpParseError::Io),
    };
    let line = strip_http_line_ending(&raw_line, true).ok_or(HttpParseError::BadRequest)?;
    let line_str = std::str::from_utf8(line).map_err(|_| HttpParseError::BadRequest)?;
    let mut parts = line_str.split(' ');
    let method = parts.next().ok_or(HttpParseError::BadRequest)?;
    let target = parts.next().ok_or(HttpParseError::BadRequest)?;
    let version = parts.next().ok_or(HttpParseError::BadRequest)?;
    if parts.next().is_some() || !is_http_token(method) || !target.starts_with('/') {
        return Err(HttpParseError::BadRequest);
    }
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(HttpParseError::BadRequest),
    };

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if path.len() > FP_MAX_PATH_BYTES || query.len() > FP_MAX_QUERY_BYTES {
        return Err(HttpParseError::UriTooLong);
    }

    let mut header_count = 0usize;
    let mut header_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut has_te = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut fp_version: Option<String> = None;
    let mut fp_auth: Option<String> = None;
    let mut fp_data_raw = String::new();
    let mut xff_parts: Vec<String> = Vec::new();
    let mut cf_ip: Option<String> = None;
    let mut cf_ip_count = 0usize;

    loop {
        let rem_hdr = FP_MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if rem_hdr == 0 {
            return Err(HttpParseError::BadRequest);
        }
        let hline_raw = match read_bounded_line(reader, rem_hdr).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(HttpParseError::Io),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(HttpParseError::BadRequest);
            }
            Err(_) => return Err(HttpParseError::Io),
        };
        header_bytes = header_bytes.saturating_add(hline_raw.len());
        if header_bytes > FP_MAX_HEADER_BYTES {
            return Err(HttpParseError::BadRequest);
        }
        let hline = strip_http_line_ending(&hline_raw, true).ok_or(HttpParseError::BadRequest)?;
        if hline.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > FP_MAX_HEADERS {
            return Err(HttpParseError::BadRequest);
        }
        let hstr = std::str::from_utf8(hline).map_err(|_| HttpParseError::BadRequest)?;
        let (name, val_raw) = hstr.split_once(':').ok_or(HttpParseError::BadRequest)?;
        if !is_http_token(name) {
            return Err(HttpParseError::BadRequest);
        }
        let val = val_raw.trim_matches(|c| c == ' ' || c == '\t');

        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpParseError::BadRequest);
            }
            let cl = parse_ascii_u64(val).ok_or(HttpParseError::BadRequest)?;
            let cl_usize = usize::try_from(cl).map_err(|_| HttpParseError::PayloadTooLarge)?;
            if cl_usize > FP_MAX_HTTP_BODY_BYTES {
                return Err(HttpParseError::PayloadTooLarge);
            }
            content_length = Some(cl_usize);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if has_te {
                return Err(HttpParseError::BadRequest);
            }
            has_te = true;
            if val.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(HttpParseError::BadRequest);
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    conn_close = true;
                } else if t.eq_ignore_ascii_case("keep-alive") {
                    conn_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case("x-fp-version") {
            if !val.is_empty() {
                fp_version = Some(val.to_string());
            }
        } else if name.eq_ignore_ascii_case("x-fp-auth") {
            if !val.is_empty() {
                fp_auth = Some(val.to_string());
            }
        } else if name.eq_ignore_ascii_case("x-fp-data")
            || (name.len() > 10 && name[..10].eq_ignore_ascii_case("x-fp-data-"))
        {
            if fp_data_raw.len().saturating_add(val.len()) > FP_MAX_HEADER_DATA_BYTES {
                return Err(HttpParseError::BadRequest);
            }
            fp_data_raw.push_str(val);
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            if !val.is_empty() {
                xff_parts.push(val.to_string());
            }
        } else if name.eq_ignore_ascii_case("cf-connecting-ip") {
            cf_ip_count += 1;
            if cf_ip_count == 1 && !val.is_empty() && !val.contains(',') {
                cf_ip = Some(val.to_string());
            } else {
                cf_ip = None;
            }
        }
    }

    if has_te && content_length.is_some() {
        return Err(HttpParseError::BadRequest);
    }

    let has_body_carrier = chunked || content_length.unwrap_or(0) > 0;
    let keep_alive = if conn_close {
        false
    } else if is_http11 {
        true
    } else {
        conn_keep_alive
    };
    let x_forwarded_for = if xff_parts.is_empty() {
        None
    } else {
        Some(xff_parts.join(", "))
    };

    Ok(Some(ParsedHttpHead {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        keep_alive,
        fp_version,
        fp_auth,
        fp_data_raw,
        content_length,
        chunked,
        has_body_carrier,
        x_forwarded_for,
        cf_connecting_ip: cf_ip,
    }))
}

async fn read_exact_incremental<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    mut remaining: usize,
) -> Result<(), HttpParseError> {
    if remaining == 0 {
        return Ok(());
    }
    let mut tmp = vec![0u8; remaining.min(8192)];
    while remaining > 0 {
        let want = remaining.min(tmp.len());
        let n = reader
            .read(&mut tmp[..want])
            .await
            .map_err(|_| HttpParseError::Io)?;
        if n == 0 {
            return Err(HttpParseError::Io);
        }
        out.extend_from_slice(&tmp[..n]);
        remaining -= n;
    }
    Ok(())
}

async fn read_http_body_incremental<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    chunked: bool,
    content_length: Option<usize>,
) -> Result<Vec<u8>, HttpParseError> {
    if chunked {
        return read_chunked_body(reader, FP_MAX_HTTP_BODY_BYTES).await;
    }
    let Some(cl) = content_length else {
        return Ok(Vec::new());
    };
    if cl == 0 {
        return Ok(Vec::new());
    }
    if cl > FP_MAX_HTTP_BODY_BYTES {
        return Err(HttpParseError::PayloadTooLarge);
    }
    let mut body = Vec::with_capacity(cl.min(4096));
    read_exact_incremental(reader, &mut body, cl).await?;
    Ok(body)
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpParseError> {
    let mut out = Vec::new();
    loop {
        let size_raw = match read_bounded_line(reader, FP_MAX_CHUNK_LINE_BYTES).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(HttpParseError::Io),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                return Err(HttpParseError::BadRequest);
            }
            Err(_) => return Err(HttpParseError::Io),
        };
        let size_line =
            strip_http_line_ending(&size_raw, true).ok_or(HttpParseError::BadRequest)?;
        let size_str = std::str::from_utf8(size_line).map_err(|_| HttpParseError::BadRequest)?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = parse_ascii_hex_usize(hex_part).ok_or(HttpParseError::BadRequest)?;

        if chunk_len == 0 {
            let mut trailer_lines = 0usize;
            let mut trailer_bytes = 0usize;
            loop {
                let rem_tr = FP_MAX_TRAILER_BYTES.saturating_sub(trailer_bytes);
                if rem_tr == 0 {
                    return Err(HttpParseError::BadRequest);
                }
                let t_raw = match read_bounded_line(reader, rem_tr).await {
                    Ok(Some(l)) => l,
                    Ok(None) => return Err(HttpParseError::Io),
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        return Err(HttpParseError::BadRequest);
                    }
                    Err(_) => return Err(HttpParseError::Io),
                };
                trailer_bytes = trailer_bytes.saturating_add(t_raw.len());
                if trailer_bytes > FP_MAX_TRAILER_BYTES {
                    return Err(HttpParseError::BadRequest);
                }
                let tline =
                    strip_http_line_ending(&t_raw, true).ok_or(HttpParseError::BadRequest)?;
                if tline.is_empty() {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > FP_MAX_TRAILER_LINES {
                    return Err(HttpParseError::BadRequest);
                }
            }
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(HttpParseError::PayloadTooLarge);
        }
        read_exact_incremental(reader, &mut out, chunk_len).await?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|_| HttpParseError::Io)?;
        if crlf != *b"\r\n" {
            return Err(HttpParseError::BadRequest);
        }
    }
}

async fn write_plain_http<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &str,
    is_head: bool,
    keep_alive: bool,
    stop: &CancellationToken,
) -> io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: {conn}\r\n\
         \r\n",
        body.len()
    );
    match cancel_or_timeout(FP_WRITE_TIMEOUT, stop, async {
        if is_head {
            writer.write_all(hdr.as_bytes()).await?;
        } else {
            write_all_vectored(writer, &[hdr.as_bytes(), body.as_bytes()]).await?;
        }
        writer.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "FP HTTP response write timed out or cancelled",
        )),
    }
}

async fn write_fp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    http_status: u16,
    status_text: &str,
    env: &FpResponseEnvelope,
    is_head: bool,
    keep_alive: bool,
    stop: &CancellationToken,
) -> io::Result<()> {
    let hdr_frame = env.encode_header();
    let resp_b64 = URL_SAFE_NO_PAD.encode(hdr_frame);
    debug_assert_eq!(resp_b64.len(), FP_RESP_HEADER_B64_LEN);

    let data_hdr =
        if is_head && !env.payload.is_empty() && env.payload.len() <= FP_HEAD_MAX_DOWN_BYTES {
            format!("X-FP-Data: {}\r\n", URL_SAFE_NO_PAD.encode(&env.payload))
        } else {
            String::new()
        };

    let body_len = if is_head {
        0
    } else {
        FP_RESP_HEADER_SIZE + env.payload.len()
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let http_hdr = format!(
        "HTTP/1.1 {http_status} {status_text}\r\n\
         Content-Type: application/octet-stream\r\n\
         Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n\
         Pragma: no-cache\r\n\
         Expires: 0\r\n\
         X-Accel-Buffering: no\r\n\
         X-FP-Version: {FP_PROTO_VERSION}\r\n\
         X-FP-Resp: {resp_b64}\r\n\
         {data_hdr}\
         Content-Length: {body_len}\r\n\
         Connection: {conn}\r\n\
         \r\n"
    );

    match cancel_or_timeout(FP_WRITE_TIMEOUT, stop, async {
        if is_head {
            writer.write_all(http_hdr.as_bytes()).await?;
        } else if env.payload.is_empty() {
            write_all_vectored(writer, &[http_hdr.as_bytes(), &hdr_frame]).await?;
        } else {
            write_all_vectored(writer, &[http_hdr.as_bytes(), &hdr_frame, &env.payload]).await?;
        }
        writer.flush().await
    })
    .await
    {
        Some(res) => res,
        None => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "FP response write timed out or cancelled",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::{BoxFuture, PacketStream, ProxyStream};
    use tokio::net::{TcpStream, UdpSocket};

    struct DirectTestOutbound;

    struct DirectUdp(UdpSocket);

    impl PacketStream for DirectUdp {
        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            addr: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                let sa = match addr {
                    TargetAddr::Ip(sa) => *sa,
                    TargetAddr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), *p))
                        .await?
                        .next()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dns empty"))?,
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
            "direct-test"
        }

        fn kind(&self) -> &'static str {
            "direct-test"
        }

        fn dial_tcp<'a>(&'a self, addr: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async move {
                let stream = match addr {
                    TargetAddr::Ip(sa) => TcpStream::connect(*sa).await?,
                    TargetAddr::Domain(h, p) => TcpStream::connect((h.as_str(), *p)).await?,
                };
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream) as ProxyStream)
            })
        }

        fn dial_udp<'a>(
            &'a self,
            addr: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move {
                let bind = match addr {
                    TargetAddr::Ip(SocketAddr::V6(_)) => "[::]:0",
                    _ => "127.0.0.1:0",
                };
                let sock = UdpSocket::bind(bind).await?;
                Ok(Box::new(DirectUdp(sock)) as Box<dyn PacketStream>)
            })
        }
    }

    fn test_secret(byte: u8) -> SecretKey32 {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = byte.wrapping_add((i as u8).wrapping_mul(13));
        }
        SecretKey32::new(s)
    }

    fn build_vless_header(uuid: &Uuid, cmd: u8, addr: SocketAddr, initial: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x00);
        out.extend_from_slice(uuid.as_bytes());
        out.push(0x00); // addons len
        out.push(cmd);
        out.extend_from_slice(&addr.port().to_be_bytes());
        match addr {
            SocketAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
            }
            SocketAddr::V6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
        out.extend_from_slice(initial);
        out
    }

    struct RawHttpResp {
        status: u16,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8]) -> RawHttpResp {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(req_bytes).await.unwrap();
        conn.flush().await.unwrap();

        let mut reader = BufReader::new(conn);
        let status_line = read_bounded_line(&mut reader, 4096).await.unwrap().unwrap();
        let status_str = std::str::from_utf8(&status_line).unwrap();
        let status = status_str
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();

        let mut headers = HashMap::new();
        loop {
            let line = read_bounded_line(&mut reader, 8192).await.unwrap().unwrap();
            if line == b"\r\n" {
                break;
            }
            let s = std::str::from_utf8(&line[..line.len() - 2]).unwrap();
            let (k, v) = s.split_once(':').unwrap();
            headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }
        let cl = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; cl];
        if cl > 0 {
            reader.read_exact(&mut body).await.unwrap();
        }
        RawHttpResp {
            status,
            headers,
            body,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_fp_call(
        addr: SocketAddr,
        method: &str,
        path_and_query: &str,
        client_id: &str,
        secret: &SecretKey32,
        env: &FpRequestEnvelope<'_>,
        use_header_carrier: bool,
        extra_headers: &str,
    ) -> (RawHttpResp, FpResponseEnvelope) {
        let raw_fp = encode_fp_request(env).unwrap();
        let path_only = path_and_query.split('?').next().unwrap();
        static TEST_NONCE_SEQ: portable_atomic::AtomicU64 = portable_atomic::AtomicU64::new(1);
        let ts_str = current_epoch_ms().to_string();
        let nonce_seq = TEST_NONCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nonce = format!("0123456789abcdef{nonce_seq:016x}");
        let sig = compute_fp_hmac(
            secret, method, path_only, client_id, &ts_str, &nonce, &raw_fp,
        );
        let sig_hex = hex::encode(sig);

        let mut req_buf = Vec::new();
        if use_header_carrier {
            let b64 = URL_SAFE_NO_PAD.encode(&raw_fp);
            let split_at = b64.len() / 2;
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 X-FP-Version: fp/1\r\n\
                 X-FP-Auth: {client_id}:{ts_str}:{nonce}:{sig_hex}\r\n\
                 X-FP-Data-0: {}\r\n\
                 X-FP-Data-1: {}\r\n\
                 {extra_headers}\
                 Connection: close\r\n\
                 \r\n",
                &b64[..split_at],
                &b64[split_at..]
            );
            req_buf.extend_from_slice(req.as_bytes());
        } else {
            let req = format!(
                "{method} {path_and_query} HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 X-FP-Version: fp/1\r\n\
                 X-FP-Auth: {client_id}:{ts_str}:{nonce}:{sig_hex}\r\n\
                 Content-Length: {}\r\n\
                 {extra_headers}\
                 Connection: close\r\n\
                 \r\n",
                raw_fp.len()
            );
            req_buf.extend_from_slice(req.as_bytes());
            req_buf.extend_from_slice(&raw_fp);
        }

        let resp = send_raw_http(addr, &req_buf).await;
        let x_resp = resp
            .headers
            .get("x-fp-resp")
            .expect("missing X-FP-Resp header");
        assert_eq!(x_resp.len(), FP_RESP_HEADER_B64_LEN);
        let hdr_bytes = URL_SAFE_NO_PAD.decode(x_resp).unwrap();
        let (mut parsed, plen) = FpResponseEnvelope::decode_header(&hdr_bytes).unwrap();
        if method.eq_ignore_ascii_case("HEAD") {
            assert!(resp.body.is_empty());
            if let Some(dh) = resp.headers.get("x-fp-data") {
                parsed.payload = URL_SAFE_NO_PAD.decode(dh).unwrap();
            }
            assert_eq!(parsed.payload.len(), plen);
        } else {
            assert_eq!(resp.body.len(), FP_RESP_HEADER_SIZE + plen);
            assert_eq!(&resp.body[..FP_RESP_HEADER_SIZE], hdr_bytes.as_slice());
            parsed.payload = resp.body[FP_RESP_HEADER_SIZE..].to_vec();
        }
        (resp, parsed)
    }

    #[test]
    fn test_fp_v2_uuid_derived_secret_ban_vectors() {
        let uuid = Uuid::parse_str("11223344-5566-7788-99aa-bbccddeeff00").unwrap();
        let vless_clients = vec![VlessClientSpec { uuid, max_ips: 0 }];

        // 1. All-zero secret -> rejected.
        assert!(
            validate_fp_secret(&SecretKey32::new([0u8; 32]), "c1", None, &vless_clients).is_err()
        );

        // 2. SHA256("awgm-fp-v1:" + lowercase hyphenated UUID) -> rejected.
        let h1 = Sha256::digest(b"awgm-fp-v1:11223344-5566-7788-99aa-bbccddeeff00");
        let s1 = SecretKey32::new(h1.into());
        assert!(validate_fp_secret(&s1, "c1", None, &vless_clients).is_err());
        assert!(
            validate_fp_secret(&s1, "11223344-5566-7788-99aa-bbccddeeff00", None, &[]).is_err()
        );

        // 3. SHA256(raw 16B UUID) -> rejected.
        let h2 = Sha256::digest(uuid.as_bytes());
        let s2 = SecretKey32::new(h2.into());
        assert!(validate_fp_secret(&s2, "c1", None, &vless_clients).is_err());

        // 4. ASCII 32-byte lowercase hex without dashes -> rejected.
        let mut s3_bytes = [0u8; 32];
        s3_bytes.copy_from_slice(b"112233445566778899aabbccddeeff00");
        let s3 = SecretKey32::new(s3_bytes);
        assert!(validate_fp_secret(&s3, "c1", None, &vless_clients).is_err());

        // 5. Random unrelated 32B secret -> accepted.
        let good = test_secret(0x42);
        assert!(validate_fp_secret(&good, "c1", Some(uuid), &vless_clients).is_ok());
    }

    #[test]
    fn test_58byte_resp_header_base64url_vector() {
        // Matches xhttpd_audit_test.c: orig[i] = (i * 7 + 3) & 0xFF -> 78-char unpadded base64url.
        let mut orig = [0u8; 58];
        for (i, b) in orig.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xff) as u8;
        }
        let encoded = URL_SAFE_NO_PAD.encode(orig);
        assert_eq!(encoded.len(), 78);
        let decoded = decode_fp_b64_lenient(&encoded).unwrap();
        assert_eq!(decoded.as_slice(), &orig);
        // Lenient decoder also handles whitespace, commas, padding, and std alphabet.
        let messy = format!("  {} , {}== \r\n", &encoded[..20], &encoded[20..]);
        let decoded2 = decode_fp_b64_lenient(&messy).unwrap();
        assert_eq!(decoded2.as_slice(), &orig);
    }

    #[tokio::test]
    async fn test_fp_tcp_universal_methods_ooo_eof_and_query_guard() {
        // Start TCP echo server.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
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
                    let _ = s.shutdown().await;
                });
            }
        });

        let secret = test_secret(0x77);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "alice".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // Query-string secret guard -> 400 BAD_REQUEST.
        let open_id = [0x11u8; 16];
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: open_id,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 4096,
            payload: &payload,
        };
        let (r_badq, p_badq) = send_fp_call(
            srv_addr,
            "POST",
            "/fp?Token=abc",
            "alice",
            &secret,
            &open_env,
            false,
            "",
        )
        .await;
        assert_eq!(r_badq.status, 400);
        assert_eq!(p_badq.status, FP_STATUS_BAD_REQUEST);

        // OPEN via GET + X-FP-Data-0/X-FP-Data-1 header transport!
        let (r_open, p_open) = send_fp_call(
            srv_addr, "GET", "/fp", "alice", &secret, &open_env, true, "",
        )
        .await;
        assert_eq!(r_open.status, 200);
        assert_eq!(p_open.status, FP_STATUS_OK);
        let sid = p_open.sid;
        assert_ne!(sid, [0u8; 16]);
        assert_ne!(sid, open_id);

        // Idempotent OPEN retry returns exact same sid.
        let (r_open2, p_open2) = send_fp_call(
            srv_addr, "POST", "/fp/", "alice", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(r_open2.status, 200);
        assert_eq!(p_open2.sid, sid);

        // Send out-of-order second chunk first ("WORLD") via OPTIONS + header transport!
        let up_ooo = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: FP_REQ_FLAG_EOF,
            sid,
            up_offset: 5,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 4096,
            payload: b"WORLD",
        };
        let (r_ooo, p_ooo) = send_fp_call(
            srv_addr, "OPTIONS", "/fp", "alice", &secret, &up_ooo, true, "",
        )
        .await;
        assert_eq!(r_ooo.status, 200);
        assert_eq!(p_ooo.acked_up_offset, 0);

        // Now send gap chunk ("HELLO") via DELETE + header transport -> triggers reassembly + TCP half-close!
        let up_gap = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"HELLO",
        };
        let (r_gap, p_gap) = send_fp_call(
            srv_addr, "DELETE", "/fp", "alice", &secret, &up_gap, true, "",
        )
        .await;
        assert_eq!(r_gap.status, 200);
        assert_eq!(p_gap.acked_up_offset, 10);

        // Pull echoed bytes via HEAD (header-only X-FP-Resp + X-FP-Data, 0 body bytes)!
        let down_env = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 65_536, // clamped to 2048 by HEAD
            payload: &[],
        };
        let mut received = Vec::new();
        let mut saw_eof = false;
        for _ in 0..10 {
            let mut env = down_env.clone();
            env.ack_down_offset = received.len() as u64;
            env.want_down_offset = received.len() as u64;
            let (r_down, p_down) =
                send_fp_call(srv_addr, "HEAD", "/fp", "alice", &secret, &env, true, "").await;
            assert_eq!(r_down.status, 200);
            received.extend_from_slice(&p_down.payload);
            if (p_down.flags & FP_RESP_FLAG_TARGET_EOF) != 0
                && received.len() as u64 == p_down.target_eof_offset
            {
                saw_eof = true;
                break;
            }
        }
        assert_eq!(received, b"HELLOWORLD");
        assert!(saw_eof, "expected TARGET_EOF after client EOF half-close");

        // Invalid ack_down_offset > max_sent_down -> 400 BAD_REQUEST.
        let bad_ack = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 999,
            want_down_offset: 10,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (r_badack, p_badack) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret, &bad_ack, false, "",
        )
        .await;
        assert_eq!(r_badack.status, 400);
        assert_eq!(p_badack.status, FP_STATUS_BAD_REQUEST);

        // CLOSE returns 200 + SESSION_CLOSED and frees global buffer.
        let close_env = FpRequestEnvelope {
            op: FP_OP_CLOSE,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &[],
        };
        let (r_close, p_close) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret, &close_env, false, "",
        )
        .await;
        assert_eq!(r_close.status, 200);
        assert_ne!(p_close.flags & FP_RESP_FLAG_SESSION_CLOSED, 0);
        assert_eq!(srv.global_buf_used(), 0);
        assert_eq!(srv.active_session_count(), 0);

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_vless_udp_split_datagram_quic_reject_and_mux_reject() {
        // Start UDP echo server.
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                let _ = udp_sock.send_to(&buf[..n], src).await;
            }
        });

        let client_uuid = Uuid::new_v4();
        let secret = test_secret(0x99);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "u1".to_string(),
                secret: secret.clone(),
                owner_uuid: Some(client_uuid),
                max_ips: 0,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: client_uuid,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // 1. QUIC (UDP 443) rejected with 403 FORBIDDEN.
        let quic_payload = b"udp://127.0.0.1:443";
        let quic_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x21; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: quic_payload,
        };
        let (r_quic, p_quic) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &quic_env, false, "").await;
        assert_eq!(r_quic.status, 403);
        assert_eq!(p_quic.status, FP_STATUS_FORBIDDEN);

        // 2. VLESS MUX (cmd=0x03) inside FP_OP_OPEN rejected with 400 BAD_REQUEST.
        let mux_payload = build_vless_header(&client_uuid, 0x03, udp_addr, &[]);
        let mux_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x22; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &mux_payload,
        };
        let (r_mux, p_mux) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &mux_env, false, "").await;
        assert_eq!(r_mux.status, 400);
        assert_eq!(p_mux.status, FP_STATUS_BAD_REQUEST);

        // 3. VLESS-in-FP UDP with initial_up (`00 04 "VLUD"`).
        let open_payload =
            build_vless_header(&client_uuid, VLESS_CMD_UDP, udp_addr, b"\x00\x04VLUD");
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x23; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (r_open, p_open) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &open_env, false, "").await;
        assert_eq!(r_open.status, 200);
        let sid = p_open.sid;

        // Pull VLESS [0x00, 0x00] + echoed [0x00, 0x04, 'V', 'L', 'U', 'D'].
        let mut down_buf = Vec::new();
        for _ in 0..10 {
            let down_env = FpRequestEnvelope {
                op: FP_OP_DOWN,
                flags: 0,
                sid,
                up_offset: 0,
                ack_down_offset: down_buf.len() as u64,
                want_down_offset: down_buf.len() as u64,
                max_down_bytes: 4096,
                payload: &[],
            };
            let (_, p_d) =
                send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &down_env, false, "").await;
            down_buf.extend_from_slice(&p_d.payload);
            if down_buf.len() >= 8 {
                break;
            }
        }
        assert_eq!(down_buf, b"\x00\x00\x00\x04VLUD");

        // 4. Split UDP datagram across two FP_OP_UP calls: `\x00\x05AB` then `CDE`.
        let up1 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 8,
            want_down_offset: 8,
            max_down_bytes: 0,
            payload: b"\x00\x05AB",
        };
        let (r_u1, p_u1) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &up1, false, "").await;
        assert_eq!(r_u1.status, 200);
        assert_eq!(p_u1.acked_up_offset, 4);

        let up2 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 4,
            ack_down_offset: 8,
            want_down_offset: 8,
            max_down_bytes: 4096,
            payload: b"CDE",
        };
        let (r_u2, p_u2) =
            send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &up2, false, "").await;
        assert_eq!(r_u2.status, 200);
        assert_eq!(p_u2.acked_up_offset, 7);

        let mut down2 = p_u2.payload;
        for _ in 0..10 {
            if down2.len() >= 7 {
                break;
            }
            let down_env = FpRequestEnvelope {
                op: FP_OP_DOWN,
                flags: 0,
                sid,
                up_offset: 0,
                ack_down_offset: 8 + down2.len() as u64,
                want_down_offset: 8 + down2.len() as u64,
                max_down_bytes: 4096,
                payload: &[],
            };
            let (_, p_d) =
                send_fp_call(srv_addr, "POST", "/fp", "u1", &secret, &down_env, false, "").await;
            down2.extend_from_slice(&p_d.payload);
        }
        assert_eq!(down2, b"\x00\x05ABCDE");

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_credential_rotation_revocation_and_guard_kick() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret1 = test_secret(0x10);
        let secret2 = test_secret(0x20);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret1.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // Open session with secret1 from X-Forwarded-For: 203.0.113.10.
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x31; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_open, p_open) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret1,
            &open_env,
            false,
            "X-Forwarded-For: 203.0.113.10\r\n",
        )
        .await;
        assert_eq!(r_open.status, 200);
        let sid1 = p_open.sid;

        // Rotate credential secret1 -> secret2.
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret2.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();

        let down_old = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid1,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        // Old secret -> 401 Unauthorized.
        let (r_old, p_old) = send_fp_call(
            srv_addr, "POST", "/fp", "bob", &secret1, &down_old, false, "",
        )
        .await;
        assert_eq!(r_old.status, 401);
        assert_eq!(p_old.status, FP_STATUS_UNAUTHORIZED);

        // New secret on pre-rotation sid -> 410 Gone (session revoked on reload).
        let (r_new_oldsid, p_new_oldsid) = send_fp_call(
            srv_addr, "POST", "/fp", "bob", &secret2, &down_old, false, "",
        )
        .await;
        assert_eq!(r_new_oldsid.status, 410);
        assert_eq!(p_new_oldsid.status, FP_STATUS_UNKNOWN_SESSION);

        // Open new session with secret2, then kick bob via ServerClientGuard.
        let open2 = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x32; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_o2, p_o2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret2,
            &open2,
            false,
            "X-Forwarded-For: 203.0.113.11\r\n",
        )
        .await;
        assert_eq!(r_o2.status, 200);
        let sid2 = p_o2.sid;

        guard.kick_client("bob", false);
        let down2 = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid2,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (r_kicked, p_kicked) =
            send_fp_call(srv_addr, "POST", "/fp", "bob", &secret2, &down2, false, "").await;
        assert_eq!(r_kicked.status, 410);
        assert_eq!(p_kicked.status, FP_STATUS_UNKNOWN_SESSION);

        // Blocking bob rejects new OPEN with 429 RESOURCE_LIMIT.
        guard.set_client_blocked("bob", true);
        let open3 = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x33; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (r_blk, p_blk) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "bob",
            &secret2,
            &open3,
            false,
            "X-Forwarded-For: 203.0.113.12\r\n",
        )
        .await;
        assert_eq!(r_blk.status, 429);
        assert_eq!(p_blk.status, FP_STATUS_RESOURCE_LIMIT);

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn regression_fp_head_404_keepalive_eof_bounds_and_unrelated_reload() {
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let secret1 = test_secret(0x41);
        let secret2 = test_secret(0x42);
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "alice".to_string(),
                secret: secret1.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_task = tokio::spawn(Arc::clone(&srv).serve_listener(listener, stop.clone()));

        // 1. HEAD /wrong on keep-alive connection must emit 0 body bytes so a second request
        //    on the same TCP connection parses cleanly without HTTP/1.1 desync!
        {
            let mut conn = TcpStream::connect(srv_addr).await.unwrap();
            conn.write_all(
                b"HEAD /wrong HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n\
                  GET /also-wrong HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(conn);
            // Response 1: HEAD 404 with 0 body bytes on wire.
            let line1 = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&line1).contains(" 404 "));
            loop {
                let l = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
                if l == b"\r\n" {
                    break;
                }
            }
            // Response 2 starts immediately with "HTTP/1.1 404 Not Found\r\n" (no stray "not found\n"!)
            let line2 = read_bounded_line(&mut reader, 1024).await.unwrap().unwrap();
            assert!(
                String::from_utf8_lossy(&line2).starts_with("HTTP/1.1 404 "),
                "HEAD 404 leaked body onto keep-alive stream: {:?}",
                String::from_utf8_lossy(&line2)
            );
        }

        // 2. Open session for alice, upload 4 bytes, verify EOF with end_off < next_up_offset -> 400!
        let payload = echo_addr.to_string().into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x55; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret1, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        let up1 = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"ABCD",
        };
        let (ru1, pu1) =
            send_fp_call(srv_addr, "POST", "/fp", "alice", &secret1, &up1, false, "").await;
        assert_eq!(ru1.status, 200);
        assert_eq!(pu1.acked_up_offset, 4);

        let bad_eof = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: FP_REQ_FLAG_EOF,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: b"AB", // end_off = 2 < next_up_offset = 4
        };
        let (r_beof, p_beof) = send_fp_call(
            srv_addr, "POST", "/fp", "alice", &secret1, &bad_eof, false, "",
        )
        .await;
        assert_eq!(r_beof.status, 400);
        assert_eq!(p_beof.status, FP_STATUS_BAD_REQUEST);

        // 3. Reload adding unrelated user "carol" must NOT disrupt alice's active session!
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![
                FpCredential {
                    client_id: "alice".to_string(),
                    secret: secret1.clone(),
                    owner_uuid: None,
                    max_ips: 0,
                },
                FpCredential {
                    client_id: "carol".to_string(),
                    secret: secret2,
                    owner_uuid: None,
                    max_ips: 0,
                },
            ],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();

        let down = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 1024,
            payload: &[],
        };
        let (rd, pd) =
            send_fp_call(srv_addr, "POST", "/fp", "alice", &secret1, &down, false, "").await;
        assert_eq!(rd.status, 200);
        assert_eq!(pd.payload, b"ABCD");

        stop.cancel();
        let _ = srv_task.await;
    }

    #[test]
    fn test_fp_closed_drain_and_build_down_slice_no_panic() {
        let mut st = FpSessionState::new(None);
        st.unacked_down.extend(b"0123456789");
        st.generated_down = 10;
        st.reserved_bytes = 10;

        let (freed, lease) = st.mark_closed_and_drain();
        assert_eq!(freed, 10);
        assert!(lease.is_none());
        assert!(st.closed);
        assert!(st.unacked_down.is_empty());
        assert_eq!(st.base_acked_down, st.generated_down);

        let env = build_down_slice_locked(&mut st, [1u8; 16], 0, 1024);
        assert!(env.payload.is_empty());
        assert_ne!(env.flags & FP_RESP_FLAG_SESSION_CLOSED, 0);
    }

    #[tokio::test]
    async fn test_fp_vless_owner_uuid_mismatch_and_blocked_fp_cred_enforced() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let _echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let uuid_a = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let uuid_b = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let secret_owned = SecretKey32::new([0x31; 32]);
        let secret_shared = SecretKey32::new([0x32; 32]);

        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![
                FpCredential {
                    client_id: "owned_a".to_string(),
                    secret: secret_owned.clone(),
                    owner_uuid: Some(uuid_a),
                    max_ips: 0,
                },
                FpCredential {
                    client_id: "shared_fp".to_string(),
                    secret: secret_shared.clone(),
                    owner_uuid: None,
                    max_ips: 0,
                },
            ],
            vless_clients: vec![
                VlessClientSpec {
                    uuid: uuid_a,
                    max_ips: 0,
                },
                VlessClientSpec {
                    uuid: uuid_b,
                    max_ips: 0,
                },
            ],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let make_vless_open_payload = |u: Uuid| -> Vec<u8> {
            let mut p = Vec::new();
            p.push(0x00); // version 0
            p.extend_from_slice(u.as_bytes());
            p.push(0x00); // addons len
            p.push(VLESS_CMD_TCP);
            p.extend_from_slice(&echo_addr.port().to_be_bytes());
            p.push(0x01); // IPv4
            let IpAddr::V4(v4) = echo_addr.ip() else {
                unreachable!();
            };
            p.extend_from_slice(&v4.octets());
            p
        };

        // 1. `owned_a` (owner_uuid = uuid_a) attempting to tunnel `uuid_b` must get 403 Forbidden.
        let bad_payload = make_vless_open_payload(uuid_b);
        let open_bad = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x61; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r1, p1) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "owned_a",
            &secret_owned,
            &open_bad,
            false,
            "",
        )
        .await;
        assert_eq!(r1.status, 403);
        assert_eq!(p1.status, FP_STATUS_FORBIDDEN);

        // 2. Blocking unowned FP credential `fp:shared_fp` must block VLESS-in-FP opens even when
        //    `uuid_b` itself is not blocked.
        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), true);
        let open_blocked = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x62; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r2, p2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &open_blocked,
            false,
            "",
        )
        .await;
        assert_eq!(r2.status, 429);
        assert_eq!(p2.status, FP_STATUS_RESOURCE_LIMIT);

        // 3. Unblocking `fp:shared_fp` allows the VLESS-in-FP open to succeed, and re-blocking
        //    kicks the active session immediately.
        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), false);
        let open_ok = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x63; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &bad_payload,
        };
        let (r3, p3) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &open_ok,
            false,
            "",
        )
        .await;
        assert_eq!(r3.status, 200);
        assert_eq!(p3.status, FP_STATUS_OK);

        guard.set_client_blocked(&canonicalize_fp_client_id("shared_fp"), true);
        let down_after_block = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: p3.sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (r4, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_fp",
            &secret_shared,
            &down_after_block,
            false,
            "",
        )
        .await;
        assert_eq!(
            r4.status, 410,
            "blocking fp:shared_fp must kick live VLESS-in-FP session"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_udp_resource_limit_advances_acked_and_preserves_ooo_tail() {
        let udp_dst = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_dst.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = udp_dst.recv_from(&mut buf).await {
                let _ = rx_tx.send(buf[..n].to_vec());
            }
        });

        let secret = SecretKey32::new([0x44; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        // Tight global budget (32 bytes): enough to store a 10-byte OOO segment, but too small
        // to buffer a 40-byte trailing partial UDP frame in `udp_up_buf`.
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "udp_u".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        srv.budget.set_max(32);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let open_payload = format!("udp://{udp_addr}").into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x71; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        // Frame 1 (6 bytes total): len=4 + "PKT1" (offsets 0..6)
        // Partial Frame 2 (40 bytes total): declared len=100, 38 bytes payload (offsets 6..46)
        // OOO segment (8 bytes): offsets 46..54 (tail of Frame 2, <= 32B budget)
        let mut up0 = Vec::new();
        up0.extend_from_slice(&4u16.to_be_bytes());
        up0.extend_from_slice(b"PKT1");
        up0.extend_from_slice(&100u16.to_be_bytes());
        up0.extend_from_slice(&[b'A'; 38]);
        assert_eq!(up0.len(), 46);

        let ooo_seg = vec![b'B'; 8];
        let up_ooo = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 46,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &ooo_seg,
        };
        let (r_ooo, p_ooo) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &up_ooo, false, "",
        )
        .await;
        assert_eq!(r_ooo.status, 200);
        assert_eq!(p_ooo.acked_up_offset, 0);

        // Sending offsets 0..46 transmits PKT1 (6 bytes), then hits 32-byte global budget on
        // the 48-byte incomplete trailing frame (`40 + 8 = 48 > 32`).
        let up_head = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &up0,
        };
        let (r_head, p_head) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_u", &secret, &up_head, false, "",
        )
        .await;
        assert_eq!(r_head.status, 503);
        assert_eq!(p_head.status, FP_STATUS_RESOURCE_LIMIT);
        assert_eq!(
            p_head.acked_up_offset, 6,
            "already-transmitted PKT1 (6B) must be reflected in acked_up_offset"
        );
        let pkt1 = timeout(Duration::from_secs(2), rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pkt1, b"PKT1");

        // Verify the 8-byte OOO segment at offset 46 was restored into `pending_up` (not lost!).
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let st = sess.state.lock().unwrap();
            assert_eq!(st.next_up_offset, 6);
            assert_eq!(st.pending_up.get(&46), Some(&ooo_seg));
        }

        // Now send an overlapping `UP(offset=6, len=44)` (covering 6..50, overlapping 46..50 of
        // the already-accepted OOO segment 46..54) which again exceeds the 32-byte budget -> 503.
        // The entire accepted OOO segment `46..54` MUST survive intact in `pending_up[46]`!
        let mut overlap_up = Vec::new();
        overlap_up.extend_from_slice(&100u16.to_be_bytes());
        overlap_up.extend_from_slice(&[b'A'; 38]);
        overlap_up.extend_from_slice(&[b'B'; 4]);
        assert_eq!(overlap_up.len(), 44);
        let up_ov = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 6,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &overlap_up,
        };
        let (r_ov, p_ov) =
            send_fp_call(srv_addr, "POST", "/fp", "udp_u", &secret, &up_ov, false, "").await;
        assert_eq!(r_ov.status, 503);
        assert_eq!(p_ov.acked_up_offset, 6);
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let st = sess.state.lock().unwrap();
            assert_eq!(
                st.pending_up.get(&46),
                Some(&ooo_seg),
                "overlapping 503 UP must preserve all previously-accepted OOO bytes 46..54"
            );
        }

        stop.cancel();
        udp_task.abort();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_rejects_oversized_http_body_above_max_frame() {
        let secret = SecretKey32::new([0x45; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "bob".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let mut stream = TcpStream::connect(srv_addr).await.unwrap();
        let over = FP_MAX_HTTP_BODY_BYTES + 1;
        let req = format!(
            "POST /fp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 413"),
            "body > FP_REQ_HEADER_SIZE + FP_MAX_REQ_PAYLOAD must get 413, got: {resp_str}"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_acquire_pair_atomic_and_owner_uuid_reload_revokes_session() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let _echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let uuid_a = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let uuid_b = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let secret = SecretKey32::new([0x55; 32]);

        let guard = ServerClientGuard::new(Duration::from_secs(15));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            vless_clients: vec![
                VlessClientSpec {
                    uuid: uuid_a,
                    max_ips: 0,
                },
                VlessClientSpec {
                    uuid: uuid_b,
                    max_ips: 0,
                },
            ],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, Arc::clone(&guard), Arc::new(DirectTestOutbound)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let make_vless_open = |u: Uuid| -> Vec<u8> {
            let mut p = Vec::new();
            p.push(0x00);
            p.extend_from_slice(u.as_bytes());
            p.push(0x00);
            p.push(VLESS_CMD_TCP);
            p.extend_from_slice(&echo_addr.port().to_be_bytes());
            p.push(0x01);
            let IpAddr::V4(v4) = echo_addr.ip() else {
                unreachable!();
            };
            p.extend_from_slice(&v4.octets());
            p
        };

        // 1. Legitimate uuid_a opens a session from 203.0.113.1 on shared_max1 (max_ips=1).
        let open_a_payload = make_vless_open(uuid_a);
        let open_a = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x81; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_a_payload,
        };
        let (ra, pa) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_a,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(ra.status, 200);
        let sid_a = pa.sid;

        // 2. Blocked uuid_b tries to open from 203.0.113.2 -> MUST fail with 429 WITHOUT evicting uuid_a!
        guard.set_client_blocked(&uuid_b.hyphenated().to_string(), true);
        let open_b_payload = make_vless_open(uuid_b);
        let open_b = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x82; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_b_payload,
        };
        let (rb, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_b,
            false,
            "X-Forwarded-For: 203.0.113.2\r\n",
        )
        .await;
        assert_eq!(rb.status, 429);

        // Verify uuid_a's session is STILL alive (not evicted by blocked uuid_b!).
        let down_a = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: sid_a,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (rda, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_a,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(
            rda.status, 200,
            "blocked VLESS user must not evict legitimate user sharing FP credential"
        );

        // 3. Reloading credential owner_uuid from None -> Some(uuid_a) and back Some(uuid_a) -> None
        //    must revoke sessions whose cred_guard_client_id requirement changed.
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: Some(uuid_a),
                max_ips: 1,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: uuid_a,
                max_ips: 0,
            }],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();
        let (rda2, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_a,
            false,
            "",
        )
        .await;
        assert_eq!(rda2.status, 410);

        // Open under owner_uuid=Some(uuid_a), then reload to owner_uuid=None -> must be revoked.
        let open_owned = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x83; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_a_payload,
        };
        let (ro2, po2) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &open_owned,
            false,
            "X-Forwarded-For: 203.0.113.1\r\n",
        )
        .await;
        assert_eq!(ro2.status, 200);
        srv.reload_config(FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "shared_max1".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 1,
            }],
            vless_clients: vec![VlessClientSpec {
                uuid: uuid_a,
                max_ips: 0,
            }],
            trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        })
        .unwrap();
        let down_owned = FpRequestEnvelope {
            op: FP_OP_DOWN,
            flags: 0,
            sid: po2.sid,
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 64,
            payload: &[],
        };
        let (rdo, _) = send_fp_call(
            srv_addr,
            "POST",
            "/fp",
            "shared_max1",
            &secret,
            &down_owned,
            false,
            "",
        )
        .await;
        assert_eq!(
            rdo.status, 410,
            "owner_uuid Some -> None reload must revoke live session lacking extra_cred lease"
        );

        stop.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_fp_udp_restored_ooo_at_next_up_offset_does_not_deadlock_subsequent_chunk() {
        let udp_dst = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_dst.local_addr().unwrap();
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, _)) = udp_dst.recv_from(&mut buf).await {
                let _ = rx_tx.send(buf[..n].to_vec());
            }
        });

        let secret = SecretKey32::new([0x46; 32]);
        let guard = ServerClientGuard::new(Duration::from_secs(0));
        let cfg = FpServerConfig {
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredential {
                client_id: "udp_dl".to_string(),
                secret: secret.clone(),
                owner_uuid: None,
                max_ips: 0,
            }],
            acl: DestinationAcl {
                allow_private: true,
                allow_fakeip: false,
            },
            ..Default::default()
        };
        let srv = FpServer::new(cfg, guard, Arc::new(DirectTestOutbound)).unwrap();
        srv.budget.set_max(20);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_c = Arc::clone(&srv);
        let stop_c = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_c.serve_listener(listener, stop_c).await;
        });

        let open_payload = format!("udp://{udp_addr}").into_bytes();
        let open_env = FpRequestEnvelope {
            op: FP_OP_OPEN,
            flags: 0,
            sid: [0x72; 16],
            up_offset: 0,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &open_payload,
        };
        let (ro, po) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &open_env, false, "",
        )
        .await;
        assert_eq!(ro.status, 200);
        let sid = po.sid;

        // Frame 2 (32B total = 2B len(30) + 30B body):
        //   - Part A (16B): offsets 6..22 (fits 20B budget as OOO segment)
        //   - Part B (16B): offsets 22..38 (completes Frame 2!)
        let mut frame2 = Vec::new();
        frame2.extend_from_slice(&30u16.to_be_bytes());
        frame2.extend_from_slice(&[b'Z'; 30]);
        assert_eq!(frame2.len(), 32);

        // Store Part A at offset 6 as OOO segment, then advance `next_up_offset` to 6
        // to reproduce the exact state left after `ResourceLimit` restores an OOO segment
        // starting right at `st.next_up_offset`.
        let up_part_a = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 6,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &frame2[..16],
        };
        let (ra, _) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &up_part_a, false, "",
        )
        .await;
        assert_eq!(ra.status, 200);
        {
            let tbl = srv.table.lock().unwrap();
            let sess = tbl.sessions.get(&sid).unwrap();
            let mut st = sess.state.lock().unwrap();
            st.next_up_offset = 6;
        }

        // Client sends `UP(offset = 22, payload = frame2[16..32])` (`up_off > next_up_offset`).
        // Must splice Part A + Part B and immediately transmit Frame 2 without deadlocking!
        let up_part_b = FpRequestEnvelope {
            op: FP_OP_UP,
            flags: 0,
            sid,
            up_offset: 22,
            ack_down_offset: 0,
            want_down_offset: 0,
            max_down_bytes: 0,
            payload: &frame2[16..],
        };
        let (rb, pb) = send_fp_call(
            srv_addr, "POST", "/fp", "udp_dl", &secret, &up_part_b, false, "",
        )
        .await;
        assert_eq!(rb.status, 200);
        assert_eq!(pb.acked_up_offset, 38);
        let got_f2 = timeout(Duration::from_secs(2), rx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_f2, vec![b'Z'; 30]);

        stop.cancel();
        udp_task.abort();
        let _ = srv_task.await;
    }

    #[test]
    fn fp_replay_cache_rejects_duplicate_and_expires_after_ttl() {
        let mut rc = FpReplayCache::new();
        let key = [0x42u8; 32];
        assert!(rc.check_and_insert(key, 1_000));
        assert!(!rc.check_and_insert(key, 1_000 + FP_REPLAY_TTL_MS - 1));
        assert!(rc.check_and_insert(key, 1_000 + FP_REPLAY_TTL_MS));
    }
}
