//! Native FiniteProto (`FP01` / `fp/1`) client outbound.
//!
//! Wire-compatible with `awgm-fpc` (`c-core/fpc/fpc.c`) and `awgm-servers::fp_server`:
//! - 54-byte `FP01` request envelope + 58-byte `FP01` response envelope
//! - `fp/1` HMAC-SHA256 request authentication with 96-bit CSPRNG nonce + millisecond timestamp
//! - Universal HTTP/1.1 method modes (`auto`, `post`, `get`, `head_get`, `head`, `options`, `delete`, `put`)
//!   with automatic CDN/WAF method fallback in `auto` mode
//! - Direct TLS/uTLS/ECH/fragmented TCP keep-alive pool without any external `awgm-fpc` bridge process.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use awgm_crypto::random_bytes;
use awgm_proto::config::{OutboundConfig, TlsConfig, validate_finiteproto_v2_fields};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, dial_tcp_stream};
use crate::transport::{StreamSecurity, StreamTransport};

const FP_PROTO_MAGIC: &[u8; 4] = b"FP01";
const FP_PROTO_VERSION: &str = "fp/1";
const FP_REQ_HEADER_SIZE: usize = 54;
const FP_RESP_HEADER_SIZE: usize = 58;

const FP_OP_OPEN: u8 = 1;
const FP_OP_UP: u8 = 2;
const FP_OP_DOWN: u8 = 3;
const FP_OP_CLOSE: u8 = 4;

const FP_REQ_FLAG_EOF: u8 = 1 << 0;

const FP_STATUS_OK: u8 = 0;
const FP_STATUS_BACKPRESSURE: u8 = 6;

const FP_RESP_FLAG_TARGET_EOF: u8 = 1 << 0;
const FP_RESP_FLAG_TARGET_RESET: u8 = 1 << 1;
const FP_RESP_FLAG_SESSION_CLOSED: u8 = 1 << 2;

const FP_MAX_RESP_PAYLOAD: usize = 512 * 1024;
const FP_DOWN_CHUNK_BODY: u32 = 262_144;
const FP_DOWN_CHUNK_HEAD: u32 = 2048;
const FP_UP_CHUNK_BODY: usize = 65_536;
const FP_UP_CHUNK_HEADER: usize = 2048;
const MAX_POOL_CONNS: usize = 24;
const POOL_IDLE_TTL: Duration = Duration::from_secs(35);
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HTTP_LINE_LEN: usize = 8192;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_CHUNK_TRAILERS: usize = 32;
const BACKPRESSURE_RETRIES: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// Secret key wrapper that wipes key material on drop without adding crate dependencies.
struct FpSecret([u8; 32]);

impl FpSecret {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for FpSecret {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // SAFETY: `b` points to valid, exclusively-owned memory inside `self.0`.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FpMethodMode {
    Auto = 0,
    Post = 1,
    Get = 2,
    HeadGet = 3,
    Head = 4,
    Options = 5,
    Delete = 6,
    Put = 7,
}

impl FpMethodMode {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::Auto);
        };
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "post" => Ok(Self::Post),
            "get" => Ok(Self::Get),
            "head_get" | "head+get" | "head-get" => Ok(Self::HeadGet),
            "head" => Ok(Self::Head),
            "options" => Ok(Self::Options),
            "delete" => Ok(Self::Delete),
            "put" => Ok(Self::Put),
            other => bail!(
                "unsupported FiniteProto method '{other}' (expected auto|post|get|head_get|head|options|delete|put)"
            ),
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Post,
            2 => Self::Get,
            3 => Self::HeadGet,
            4 => Self::Head,
            5 => Self::Options,
            6 => Self::Delete,
            7 => Self::Put,
            _ => Self::Post,
        }
    }

    /// Resolves `(http_method, send_in_header)` matching `c-core/fpc/fpc.c::resolve_op_http_method`.
    fn resolve_op(self, op: u8, max_down: u32) -> (&'static str, bool) {
        match self {
            Self::Get => ("GET", true),
            Self::HeadGet => {
                if op == FP_OP_DOWN || max_down > 0 {
                    ("GET", true)
                } else {
                    ("HEAD", true)
                }
            }
            Self::Head => ("HEAD", true),
            Self::Options => ("OPTIONS", true),
            Self::Delete => ("DELETE", true),
            Self::Put => ("PUT", false),
            Self::Auto | Self::Post => ("POST", false),
        }
    }

    fn up_chunk_limit(self) -> usize {
        match self {
            Self::Post | Self::Put => FP_UP_CHUNK_BODY,
            _ => FP_UP_CHUNK_HEADER,
        }
    }
}

const AUTO_CANDIDATES: [FpMethodMode; 5] = [
    FpMethodMode::Post,
    FpMethodMode::Get,
    FpMethodMode::Options,
    FpMethodMode::Delete,
    FpMethodMode::Head,
];

/// Rejects legacy v1 UUID-derived FiniteProto secrets (matching `fpclient/manager.go` and `fp_server.rs`).
fn is_uuid_derived_secret(secret: &[u8; 32], candidate_id: &str) -> bool {
    let trimmed = candidate_id.trim();
    let Ok(parsed) = uuid::Uuid::parse_str(trimmed) else {
        return false;
    };
    let canonical = parsed.hyphenated().to_string();
    let raw = *parsed.as_bytes();
    let hex_lower = hex::encode(raw);
    let hex_upper = hex_lower.to_ascii_uppercase();

    let mut v1_hasher = Sha256::new();
    v1_hasher.update(b"awgm-fp-v1:");
    v1_hasher.update(canonical.as_bytes());
    let v1_sum: [u8; 32] = v1_hasher.finalize().into();

    let raw_sum: [u8; 32] = Sha256::digest(raw).into();

    if bool::from(secret.ct_eq(&v1_sum)) || bool::from(secret.ct_eq(&raw_sum)) {
        return true;
    }
    if bool::from(secret.as_slice().ct_eq(hex_lower.as_bytes()))
        || bool::from(secret.as_slice().ct_eq(hex_upper.as_bytes()))
    {
        return true;
    }
    false
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn compute_fp_hmac_sig(
    secret: &[u8; 32],
    method: &str,
    sign_path: &str,
    client_id: &str,
    ts_str: &str,
    nonce_hex: &str,
    body_sha256: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("valid 32-byte HMAC key");
    mac.update(FP_PROTO_VERSION.as_bytes());
    mac.update(&[0]);
    mac.update(method.as_bytes());
    mac.update(&[0]);
    mac.update(sign_path.as_bytes());
    mac.update(&[0]);
    mac.update(client_id.as_bytes());
    mac.update(&[0]);
    mac.update(ts_str.as_bytes());
    mac.update(&[0]);
    mac.update(nonce_hex.as_bytes());
    mac.update(&[0]);
    mac.update(body_sha256);
    mac.finalize().into_bytes().into()
}

#[allow(clippy::too_many_arguments)]
fn encode_fp_request(
    op: u8,
    flags: u8,
    sid: &[u8; 16],
    up_off: u64,
    ack_down_off: u64,
    want_down_off: u64,
    max_down: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut wire = Vec::with_capacity(FP_REQ_HEADER_SIZE + payload.len());
    wire.extend_from_slice(FP_PROTO_MAGIC);
    wire.push(op);
    wire.push(flags);
    wire.extend_from_slice(sid);
    wire.extend_from_slice(&up_off.to_be_bytes());
    wire.extend_from_slice(&ack_down_off.to_be_bytes());
    wire.extend_from_slice(&want_down_off.to_be_bytes());
    wire.extend_from_slice(&max_down.to_be_bytes());
    wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

#[derive(Debug, Clone)]
struct FpParsedResp {
    status: u8,
    flags: u8,
    sid: [u8; 16],
    #[allow(dead_code)]
    acked_up_offset: u64,
    down_offset_start: u64,
    down_offset_end: u64,
    target_eof_offset: u64,
    payload: Vec<u8>,
}

fn decode_fp_resp_header(hdr: &[u8]) -> Result<(FpParsedResp, usize)> {
    if hdr.len() < FP_RESP_HEADER_SIZE || &hdr[0..4] != FP_PROTO_MAGIC {
        bail!("invalid FP01 response header");
    }
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&hdr[6..22]);
    let acked_up_offset = u64::from_be_bytes(hdr[22..30].try_into().unwrap());
    let down_offset_start = u64::from_be_bytes(hdr[30..38].try_into().unwrap());
    let down_offset_end = u64::from_be_bytes(hdr[38..46].try_into().unwrap());
    let target_eof_offset = u64::from_be_bytes(hdr[46..54].try_into().unwrap());
    let payload_len = u32::from_be_bytes(hdr[54..58].try_into().unwrap()) as usize;
    if payload_len > FP_MAX_RESP_PAYLOAD {
        bail!("FP01 response payload_len {payload_len} exceeds max {FP_MAX_RESP_PAYLOAD}");
    }
    Ok((
        FpParsedResp {
            status: hdr[4],
            flags: hdr[5],
            sid,
            acked_up_offset,
            down_offset_start,
            down_offset_end,
            target_eof_offset,
            payload: Vec::new(),
        },
        payload_len,
    ))
}

/// Buffered HTTP/1.1 connection kept inside the FiniteProto keep-alive pool.
struct BufferedConn {
    stream: ProxyStream,
    buf: Vec<u8>,
    pos: usize,
    last_used: Instant,
}

impl BufferedConn {
    fn new(stream: ProxyStream) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8192),
            pos: 0,
            last_used: Instant::now(),
        }
    }

    async fn read_line(&mut self, max_len: usize) -> Result<String> {
        let mut line = Vec::with_capacity(128);
        loop {
            if let Some(rel_nl) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + rel_nl;
                if line.len() + rel_nl > max_len {
                    bail!("HTTP line exceeds limit {max_len}");
                }
                line.extend_from_slice(&self.buf[self.pos..end]);
                self.pos = end + 1;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            let avail = self.buf.len() - self.pos;
            if line.len() + avail > max_len {
                bail!("HTTP line exceeds limit {max_len}");
            }
            if avail > 0 {
                line.extend_from_slice(&self.buf[self.pos..]);
                self.buf.clear();
                self.pos = 0;
            }
            let mut tmp = vec![0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP line");
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_exact_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let buffered = self.buf.len() - self.pos;
        if buffered > 0 {
            let take = buffered.min(len);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
        }
        if out.len() < len {
            let start = out.len();
            out.resize(len, 0);
            self.stream.read_exact(&mut out[start..]).await?;
        }
        Ok(out)
    }
}

enum RpcOnceOutcome {
    Ok {
        resp: FpParsedResp,
        keep_alive: bool,
    },
    MethodRejected,
    TransportError(anyhow::Error),
}

const FP_METHOD_LOCKED_BIT: u8 = 0x80;

fn pack_method_state(mode: FpMethodMode, locked: bool) -> u8 {
    (mode as u8 & !FP_METHOD_LOCKED_BIT) | if locked { FP_METHOD_LOCKED_BIT } else { 0 }
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

struct FpClientShared {
    tag: String,
    server: TargetAddr,
    http_host: String,
    http_path: String,
    sign_path: String,
    client_id: String,
    secret: FpSecret,
    security: StreamSecurity,
    dial_opts: DialOptions,
    configured_method: FpMethodMode,
    /// Atomically packs `(active_method: bits 0..7, method_locked: bit 7)` so `on_network_change()`
    /// never exposes a torn `(Post, locked=true)` state.
    method_state: AtomicU8,
    pool: AsyncMutex<VecDeque<BufferedConn>>,
}

impl FpClientShared {
    fn load_method_state(&self) -> (FpMethodMode, bool) {
        let raw = self.method_state.load(Ordering::Acquire);
        (
            FpMethodMode::from_u8(raw & !FP_METHOD_LOCKED_BIT),
            (raw & FP_METHOD_LOCKED_BIT) != 0,
        )
    }

    fn store_method_state(&self, mode: FpMethodMode, locked: bool) {
        self.method_state
            .store(pack_method_state(mode, locked), Ordering::Release);
    }
    async fn dial_fresh_conn(&self) -> Result<BufferedConn> {
        let hs_timeout = self.dial_opts.connect_timeout;
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("finiteproto '{}' dial server {}", self.tag, self.server))?;
        let label = format!("finiteproto '{}'", self.tag);
        let secured = self
            .security
            .wrap_stream_with_resolver(tcp, Some(&self.dial_opts), hs_timeout, &label)
            .await?;
        Ok(BufferedConn::new(secured))
    }

    async fn acquire_conn(&self) -> Result<(BufferedConn, bool)> {
        let now = Instant::now();
        {
            let mut pool = self.pool.lock().await;
            while let Some(conn) = pool.pop_back() {
                if now.saturating_duration_since(conn.last_used) <= POOL_IDLE_TTL {
                    return Ok((conn, true));
                }
            }
        }
        let conn = self.dial_fresh_conn().await?;
        Ok((conn, false))
    }

    async fn release_conn(&self, mut conn: BufferedConn) {
        // Never return a connection with unread/unsolicited trailing bytes back to the pool.
        if conn.pos < conn.buf.len() {
            return;
        }
        conn.last_used = Instant::now();
        let mut pool = self.pool.lock().await;
        if pool.len() < MAX_POOL_CONNS {
            pool.push_back(conn);
        }
    }

    async fn clear_pool(&self) {
        let mut pool = self.pool.lock().await;
        pool.clear();
    }

    fn effective_up_chunk_limit(&self) -> usize {
        let (mode, locked) = self.load_method_state();
        if self.configured_method == FpMethodMode::Auto && !locked {
            return FP_UP_CHUNK_HEADER;
        }
        mode.up_chunk_limit()
    }

    async fn rpc_once(
        &self,
        conn: &mut BufferedConn,
        http_method: &str,
        send_in_header: bool,
        nonce_hex: &str,
        wire_req: &[u8],
        auth_hdr: &str,
    ) -> RpcOnceOutcome {
        let io_fut = async {
            if send_in_header {
                let b64 = URL_SAFE_NO_PAD.encode(wire_req);
                let qsep = if self.http_path.contains('?') {
                    '&'
                } else {
                    '?'
                };
                let req = format!(
                    "{http_method} {}{qsep}_={nonce_hex} HTTP/1.1\r\n\
                     Host: {}\r\n\
                     User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n\
                     Accept: application/octet-stream, */*\r\n\
                     Cache-Control: no-store, no-cache\r\n\
                     Pragma: no-cache\r\n\
                     Connection: keep-alive\r\n\
                     X-FP-Version: {FP_PROTO_VERSION}\r\n\
                     X-FP-Auth: {auth_hdr}\r\n\
                     X-FP-Data: {b64}\r\n\
                     \r\n",
                    self.http_path, self.http_host
                );
                conn.stream.write_all(req.as_bytes()).await?;
                conn.stream.flush().await?;
            } else {
                let hdr = format!(
                    "{http_method} {} HTTP/1.1\r\n\
                     Host: {}\r\n\
                     User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n\
                     Content-Type: application/octet-stream\r\n\
                     Accept: application/octet-stream\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: keep-alive\r\n\
                     X-FP-Version: {FP_PROTO_VERSION}\r\n\
                     X-FP-Auth: {auth_hdr}\r\n\
                     Content-Length: {}\r\n\
                     \r\n",
                    self.http_path,
                    self.http_host,
                    wire_req.len()
                );
                conn.stream.write_all(hdr.as_bytes()).await?;
                if !wire_req.is_empty() {
                    conn.stream.write_all(wire_req).await?;
                }
                conn.stream.flush().await?;
            }

            let status_line = conn.read_line(MAX_HTTP_LINE_LEN).await?;
            let http_status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line '{status_line}'"))?;

            let mut content_len: Option<usize> = None;
            let mut chunked = false;
            let is_http10 = status_line.starts_with("HTTP/1.0");
            let mut saw_close = false;
            let mut saw_keep_alive = false;
            let mut has_fp_version = false;
            let mut resp_hdr_b64 = String::new();
            let mut resp_data_b64 = String::new();

            let mut saw_header_end = false;
            for _ in 0..MAX_HTTP_HEADERS {
                let line = conn.read_line(MAX_HTTP_LINE_LEN).await?;
                if line.is_empty() {
                    saw_header_end = true;
                    break;
                }
                let Some((k, v)) = line.split_once(':') else {
                    continue;
                };
                let val = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("invalid Content-Length '{val}'");
                    }
                    let cl = val
                        .parse::<usize>()
                        .with_context(|| format!("invalid Content-Length '{val}'"))?;
                    if let Some(prev) = content_len
                        && prev != cl
                    {
                        bail!("conflicting duplicate Content-Length headers ({prev} vs {cl})");
                    }
                    content_len = Some(cl);
                } else if k.eq_ignore_ascii_case("transfer-encoding") {
                    if val.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                } else if k.eq_ignore_ascii_case("connection") {
                    let low = val.to_ascii_lowercase();
                    if low.contains("close") {
                        saw_close = true;
                    } else if low.contains("keep-alive") {
                        saw_keep_alive = true;
                    }
                } else if k.eq_ignore_ascii_case("x-fp-version") {
                    has_fp_version = true;
                } else if k.eq_ignore_ascii_case("x-fp-resp") {
                    resp_hdr_b64 = val.to_string();
                } else if k.eq_ignore_ascii_case("x-fp-data") {
                    resp_data_b64 = val.to_string();
                }
            }
            if !saw_header_end {
                bail!("HTTP response exceeded maximum header count ({MAX_HTTP_HEADERS})");
            }
            if chunked && content_len.is_some() {
                bail!(
                    "ambiguous HTTP response with both Transfer-Encoding: chunked and Content-Length"
                );
            }
            // RFC 9112: `Connection: close` always takes precedence over `keep-alive`.
            let conn_close = if saw_close {
                true
            } else if saw_keep_alive {
                false
            } else {
                is_http10
            };

            let is_head_req = http_method.eq_ignore_ascii_case("HEAD");
            if !has_fp_version && resp_hdr_b64.is_empty() && http_status != 200 {
                return Ok(RpcOnceOutcome::MethodRejected);
            }

            if is_head_req || (content_len == Some(0) && !chunked && !resp_hdr_b64.is_empty()) {
                if resp_hdr_b64.is_empty() {
                    return Ok(RpcOnceOutcome::MethodRejected);
                }
                let rhdr = URL_SAFE_NO_PAD
                    .decode(resp_hdr_b64.as_bytes())
                    .context("invalid X-FP-Resp base64url")?;
                if rhdr.len() != FP_RESP_HEADER_SIZE {
                    bail!("unexpected X-FP-Resp decoded size {}", rhdr.len());
                }
                let (mut resp, payload_len) = decode_fp_resp_header(&rhdr)?;
                if payload_len > 0 {
                    if resp_data_b64.is_empty() {
                        bail!("X-FP-Resp declares {payload_len} payload bytes without X-FP-Data");
                    }
                    let decoded = URL_SAFE_NO_PAD
                        .decode(resp_data_b64.as_bytes())
                        .context("invalid X-FP-Data base64url")?;
                    if decoded.len() != payload_len {
                        bail!(
                            "X-FP-Data decoded size {} != header payload_len {}",
                            decoded.len(),
                            payload_len
                        );
                    }
                    resp.payload = decoded;
                }
                return Ok(RpcOnceOutcome::Ok {
                    resp,
                    keep_alive: !conn_close && conn.pos == conn.buf.len(),
                });
            }

            let max_resp_body = FP_RESP_HEADER_SIZE + FP_MAX_RESP_PAYLOAD;
            let full_body = if chunked {
                let mut body = Vec::with_capacity(4096);
                loop {
                    let cl_line = conn.read_line(128).await?;
                    let hex_part = cl_line.split(';').next().unwrap_or("").trim();
                    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        bail!("invalid chunk size '{cl_line}'");
                    }
                    let clen = usize::from_str_radix(hex_part, 16)
                        .with_context(|| format!("invalid chunk size '{cl_line}'"))?;
                    if clen == 0 {
                        let mut saw_trailer_end = false;
                        for _ in 0..=MAX_CHUNK_TRAILERS {
                            let tl = conn.read_line(MAX_HTTP_LINE_LEN).await?;
                            if tl.is_empty() {
                                saw_trailer_end = true;
                                break;
                            }
                        }
                        if !saw_trailer_end {
                            bail!(
                                "HTTP chunked response exceeded maximum trailers ({MAX_CHUNK_TRAILERS})"
                            );
                        }
                        break;
                    }
                    if clen > max_resp_body.saturating_sub(body.len()) {
                        bail!("chunked FP01 body exceeds max {max_resp_body}");
                    }
                    let chunk = conn.read_exact_bytes(clen).await?;
                    body.extend_from_slice(&chunk);
                    let crlf = conn.read_line(8).await?;
                    if !crlf.is_empty() {
                        bail!("expected CRLF after chunk payload");
                    }
                }
                body
            } else {
                let Some(cl) = content_len else {
                    if !has_fp_version && http_status != 200 {
                        return Ok(RpcOnceOutcome::MethodRejected);
                    }
                    bail!("missing Content-Length in FP01 response");
                };
                if cl < FP_RESP_HEADER_SIZE || cl > max_resp_body {
                    if !has_fp_version && http_status != 200 {
                        return Ok(RpcOnceOutcome::MethodRejected);
                    }
                    bail!("invalid FP01 response Content-Length {cl}");
                }
                conn.read_exact_bytes(cl).await?
            };

            if full_body.len() < FP_RESP_HEADER_SIZE || &full_body[0..4] != FP_PROTO_MAGIC {
                if !has_fp_version && http_status != 200 {
                    return Ok(RpcOnceOutcome::MethodRejected);
                }
                bail!("FP01 response body missing FP01 magic");
            }
            let (mut resp, payload_len) = decode_fp_resp_header(&full_body[..FP_RESP_HEADER_SIZE])?;
            let rem = full_body.len() - FP_RESP_HEADER_SIZE;
            if payload_len != rem {
                bail!("FP01 payload_len {payload_len} != body remainder {rem}");
            }
            if rem > 0 {
                resp.payload = full_body[FP_RESP_HEADER_SIZE..].to_vec();
            }
            Ok(RpcOnceOutcome::Ok {
                resp,
                keep_alive: !conn_close && conn.pos == conn.buf.len(),
            })
        };

        match tokio::time::timeout(RPC_IO_TIMEOUT, io_fut).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => RpcOnceOutcome::TransportError(e),
            Err(_) => RpcOnceOutcome::TransportError(anyhow::anyhow!("FP01 RPC I/O timeout")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn rpc(
        &self,
        op: u8,
        flags: u8,
        sid: &[u8; 16],
        up_off: u64,
        ack_down_off: u64,
        want_down_off: u64,
        max_down: u32,
        payload: &[u8],
    ) -> Result<FpParsedResp> {
        let (cur_mode, locked) = self.load_method_state();
        let max_modes = if self.configured_method == FpMethodMode::Auto && !locked {
            AUTO_CANDIDATES.len()
        } else {
            1
        };
        let start_idx = AUTO_CANDIDATES
            .iter()
            .position(|&m| m == cur_mode)
            .unwrap_or(0);

        let mut last_err = anyhow::anyhow!("FP01 RPC failed");
        for m_step in 0..max_modes {
            let mode = if max_modes > 1 {
                AUTO_CANDIDATES[(start_idx + m_step) % AUTO_CANDIDATES.len()]
            } else {
                cur_mode
            };
            let eff_max_down = if mode == FpMethodMode::Head && max_down > FP_DOWN_CHUNK_HEAD {
                FP_DOWN_CHUNK_HEAD
            } else {
                max_down
            };
            let (http_method, send_in_header) = mode.resolve_op(op, eff_max_down);
            if send_in_header && payload.len() > FP_UP_CHUNK_HEADER {
                last_err = anyhow::anyhow!(
                    "FiniteProto header-carried method '{http_method}' cannot carry {} payload bytes (max {FP_UP_CHUNK_HEADER})",
                    payload.len()
                );
                continue;
            }

            let wire = encode_fp_request(
                op,
                flags,
                sid,
                up_off,
                ack_down_off,
                want_down_off,
                eff_max_down,
                payload,
            );
            let body_sum: [u8; 32] = Sha256::digest(&wire).into();

            let mut try_next_method = false;
            for attempt in 0..2 {
                // Generate fresh nonce, timestamp, and HMAC signature per attempt so retries on a
                // fresh connection never collide with CDN caches or replay-protection windows.
                let mut nonce_raw = [0u8; 12];
                random_bytes(&mut nonce_raw)?;
                let nonce_hex = hex::encode(nonce_raw);
                let ts_str = epoch_ms().to_string();
                let sig = compute_fp_hmac_sig(
                    self.secret.as_bytes(),
                    http_method,
                    &self.sign_path,
                    &self.client_id,
                    &ts_str,
                    &nonce_hex,
                    &body_sum,
                );
                let sig_hex = hex::encode(sig);
                let auth_hdr = format!("{}:{}:{}:{}", self.client_id, ts_str, nonce_hex, sig_hex);

                let (mut conn, reused) = if attempt == 0 {
                    self.acquire_conn().await?
                } else {
                    (self.dial_fresh_conn().await?, false)
                };
                match self
                    .rpc_once(
                        &mut conn,
                        http_method,
                        send_in_header,
                        &nonce_hex,
                        &wire,
                        &auth_hdr,
                    )
                    .await
                {
                    RpcOnceOutcome::Ok { resp, keep_alive } => {
                        if keep_alive {
                            self.release_conn(conn).await;
                        }
                        if !locked {
                            self.store_method_state(mode, true);
                        }
                        return Ok(resp);
                    }
                    RpcOnceOutcome::MethodRejected => {
                        if self.configured_method == FpMethodMode::Auto && locked {
                            self.store_method_state(cur_mode, false);
                        }
                        last_err = anyhow::anyhow!(
                            "FiniteProto method '{http_method}' rejected by intermediate proxy/CDN"
                        );
                        try_next_method = true;
                        break;
                    }
                    RpcOnceOutcome::TransportError(e) => {
                        last_err = e;
                        if !reused {
                            try_next_method = true;
                            break;
                        }
                    }
                }
            }
            if !try_next_method {
                break;
            }
        }
        Err(last_err)
    }
}

enum UpCmd {
    Data(Bytes),
    Eof(oneshot::Sender<io::Result<()>>),
}

type ReserveFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<UpCmd>, mpsc::error::SendError<()>>> + Send>,
>;

struct FiniteProtoStream {
    shared: Arc<FpClientShared>,
    sid: [u8; 16],
    close_sent: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    down_rx: mpsc::Receiver<io::Result<Bytes>>,
    /// Non-blocking side channel for fatal uplink errors so `up_handle` never holds `down_tx`
    /// (preserving immediate server-initiated `TARGET_EOF` half-close) and never deadlocks on a full `down_rx`.
    up_err_rx: Option<oneshot::Receiver<io::Error>>,
    read_buf: Bytes,
    up_tx: Option<mpsc::Sender<UpCmd>>,
    pending_reserve: Option<ReserveFuture>,
    pending_shutdown: Option<oneshot::Receiver<io::Result<()>>>,
    shutdown_completed: bool,
    down_handle: tokio::task::JoinHandle<()>,
    up_handle: tokio::task::JoinHandle<()>,
}

impl FiniteProtoStream {
    fn new(shared: Arc<FpClientShared>, sid: [u8; 16]) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let close_sent = Arc::new(AtomicBool::new(false));
        let (down_tx, down_rx) = mpsc::channel::<io::Result<Bytes>>(8);
        let (up_err_tx, up_err_rx) = oneshot::channel::<io::Error>();
        let (up_tx, mut up_rx) = mpsc::channel::<UpCmd>(8);

        let d_shared = Arc::clone(&shared);
        let d_stop = Arc::clone(&stop_flag);
        let d_dropped = Arc::clone(&dropped);
        let down_handle = tokio::spawn(async move {
            let mut down_cursor: u64 = 0;
            while !d_stop.load(Ordering::Acquire) {
                let resp = match d_shared
                    .rpc(
                        FP_OP_DOWN,
                        0,
                        &sid,
                        0,
                        down_cursor,
                        down_cursor,
                        FP_DOWN_CHUNK_BODY,
                        &[],
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        d_stop.store(true, Ordering::Release);
                        if !d_dropped.load(Ordering::Acquire) {
                            let _ = down_tx.send(Err(io::Error::other(e.to_string()))).await;
                        }
                        break;
                    }
                };
                if resp.status == FP_STATUS_BACKPRESSURE {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
                if resp.status != FP_STATUS_OK {
                    d_stop.store(true, Ordering::Release);
                    if !d_dropped.load(Ordering::Acquire) {
                        let _ = down_tx
                            .send(Err(io::Error::other(format!(
                                "FiniteProto DOWN status {}",
                                resp.status
                            ))))
                            .await;
                    }
                    break;
                }
                if resp
                    .down_offset_start
                    .checked_add(resp.payload.len() as u64)
                    != Some(resp.down_offset_end)
                {
                    d_stop.store(true, Ordering::Release);
                    if !d_dropped.load(Ordering::Acquire) {
                        let _ = down_tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "FiniteProto inconsistent DOWN offset range {}..{} for {} bytes",
                                    resp.down_offset_start,
                                    resp.down_offset_end,
                                    resp.payload.len()
                                ),
                            )))
                            .await;
                    }
                    break;
                }
                let mut delivered = 0u64;
                if !resp.payload.is_empty() {
                    if resp.down_offset_start > down_cursor {
                        d_stop.store(true, Ordering::Release);
                        if !d_dropped.load(Ordering::Acquire) {
                            let _ = down_tx
                                .send(Err(io::Error::other(format!(
                                    "FiniteProto non-contiguous DOWN offset {} > cursor {}",
                                    resp.down_offset_start, down_cursor
                                ))))
                                .await;
                        }
                        break;
                    }
                    if resp.down_offset_end > down_cursor {
                        let skip = usize::try_from(down_cursor - resp.down_offset_start)
                            .unwrap_or(usize::MAX);
                        if skip < resp.payload.len() {
                            let slice = Bytes::copy_from_slice(&resp.payload[skip..]);
                            let n = slice.len() as u64;
                            if down_tx.send(Ok(slice)).await.is_err() {
                                break;
                            }
                            down_cursor = down_cursor.saturating_add(n);
                            delivered = n;
                        }
                    }
                }
                let clean_eof = (resp.flags & FP_RESP_FLAG_TARGET_EOF) != 0
                    && down_cursor >= resp.target_eof_offset;
                if (resp.flags & (FP_RESP_FLAG_TARGET_RESET | FP_RESP_FLAG_SESSION_CLOSED)) != 0 {
                    d_stop.store(true, Ordering::Release);
                    if !d_dropped.load(Ordering::Acquire) && !clean_eof {
                        let _ = down_tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "FiniteProto session terminated abnormally",
                            )))
                            .await;
                    }
                    break;
                }
                if clean_eof {
                    break;
                }
                if delivered == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });

        let u_shared = Arc::clone(&shared);
        let u_stop = Arc::clone(&stop_flag);
        let u_dropped = Arc::clone(&dropped);
        let mut up_err_tx = Some(up_err_tx);
        let up_handle = tokio::spawn(async move {
            let mut up_offset: u64 = 0;
            while let Some(cmd) = up_rx.recv().await {
                if u_stop.load(Ordering::Acquire) {
                    if let UpCmd::Eof(ack) = cmd {
                        let _ = ack.send(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "FiniteProto session closed",
                        )));
                    }
                    break;
                }
                match cmd {
                    UpCmd::Data(data) => {
                        let mut pos = 0usize;
                        let mut fail_err: Option<io::Error> = None;
                        while pos < data.len() {
                            let limit = u_shared.effective_up_chunk_limit().max(256);
                            let end = (pos + limit).min(data.len());
                            let chunk = &data[pos..end];
                            let mut ok = false;
                            let mut chunk_err: Option<io::Error> = None;
                            for _ in 0..BACKPRESSURE_RETRIES {
                                match u_shared
                                    .rpc(FP_OP_UP, 0, &sid, up_offset, 0, 0, 0, chunk)
                                    .await
                                {
                                    Ok(r)
                                        if r.status == FP_STATUS_OK
                                            && (r.flags
                                                & (FP_RESP_FLAG_TARGET_RESET
                                                    | FP_RESP_FLAG_SESSION_CLOSED))
                                                == 0 =>
                                    {
                                        ok = true;
                                        break;
                                    }
                                    Ok(r) if r.status == FP_STATUS_BACKPRESSURE => {
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                        continue;
                                    }
                                    Ok(r)
                                        if (r.flags
                                            & (FP_RESP_FLAG_TARGET_RESET
                                                | FP_RESP_FLAG_SESSION_CLOSED))
                                            != 0 =>
                                    {
                                        chunk_err = Some(io::Error::new(
                                            io::ErrorKind::ConnectionReset,
                                            "FiniteProto session reset during UP",
                                        ));
                                        break;
                                    }
                                    Ok(r) => {
                                        chunk_err = Some(io::Error::other(format!(
                                            "FiniteProto UP status {}",
                                            r.status
                                        )));
                                        break;
                                    }
                                    Err(e) => {
                                        chunk_err = Some(io::Error::other(e.to_string()));
                                        break;
                                    }
                                }
                            }
                            if !ok {
                                fail_err = Some(chunk_err.unwrap_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "FiniteProto UP backpressure retries exhausted",
                                    )
                                }));
                                break;
                            }
                            up_offset = up_offset.saturating_add(chunk.len() as u64);
                            pos = end;
                        }
                        if let Some(err) = fail_err {
                            if !u_dropped.load(Ordering::Acquire)
                                && let Some(tx) = up_err_tx.take()
                            {
                                let _ = tx.send(err);
                            }
                            u_stop.store(true, Ordering::Release);
                            break;
                        }
                    }
                    UpCmd::Eof(ack) => {
                        let res = u_shared
                            .rpc(FP_OP_UP, FP_REQ_FLAG_EOF, &sid, up_offset, 0, 0, 0, &[])
                            .await
                            .map_err(|e| io::Error::other(e.to_string()))
                            .and_then(|r| {
                                if (r.flags
                                    & (FP_RESP_FLAG_TARGET_RESET | FP_RESP_FLAG_SESSION_CLOSED))
                                    != 0
                                {
                                    Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "FiniteProto session reset during UP EOF",
                                    ))
                                } else if r.status == FP_STATUS_OK {
                                    Ok(())
                                } else {
                                    Err(io::Error::other(format!(
                                        "FiniteProto UP EOF status {}",
                                        r.status
                                    )))
                                }
                            });
                        if let Err(ref e) = res {
                            if !u_dropped.load(Ordering::Acquire)
                                && let Some(tx) = up_err_tx.take()
                            {
                                let _ = tx.send(io::Error::new(e.kind(), e.to_string()));
                            }
                            u_stop.store(true, Ordering::Release);
                        }
                        let _ = ack.send(res);
                        break;
                    }
                }
            }
        });

        Self {
            shared,
            sid,
            close_sent,
            dropped,
            stop_flag,
            down_rx,
            up_err_rx: Some(up_err_rx),
            read_buf: Bytes::new(),
            up_tx: Some(up_tx),
            pending_reserve: None,
            pending_shutdown: None,
            shutdown_completed: false,
            down_handle,
            up_handle,
        }
    }
}

impl Drop for FiniteProtoStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
        self.stop_flag.store(true, Ordering::Release);
        self.up_tx.take();
        self.down_handle.abort();
        self.up_handle.abort();
        if !self.close_sent.swap(true, Ordering::AcqRel) {
            let shared = Arc::clone(&self.shared);
            let sid = self.sid;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        shared.rpc(FP_OP_CLOSE, 0, &sid, 0, 0, 0, 0, &[]),
                    )
                    .await;
                });
            }
        }
    }
}

impl AsyncRead for FiniteProtoStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            let _ = this.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        match this.down_rx.poll_recv(cx) {
            Poll::Pending => {
                if let Some(rx) = this.up_err_rx.as_mut() {
                    match Pin::new(rx).poll(cx) {
                        Poll::Ready(Ok(err)) => {
                            this.up_err_rx = None;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Err(_)) => {
                            this.up_err_rx = None;
                        }
                        Poll::Pending => {}
                    }
                }
                Poll::Pending
            }
            Poll::Ready(None) => {
                if let Some(mut rx) = this.up_err_rx.take()
                    && let Ok(err) = rx.try_recv()
                {
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            Poll::Ready(Some(Ok(mut chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    let _ = chunk.split_to(n);
                    this.read_buf = chunk;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for FiniteProtoStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.stop_flag.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FiniteProto uplink closed",
            )));
        }
        let Some(tx) = this.up_tx.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FiniteProto uplink already shut down",
            )));
        };
        let fut = this
            .pending_reserve
            .get_or_insert_with(|| Box::pin(tx.clone().reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.pending_reserve = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "FiniteProto uplink worker exited",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.pending_reserve = None;
                let take = buf.len().min(FP_UP_CHUNK_BODY);
                permit.send(UpCmd::Data(Bytes::copy_from_slice(&buf[..take])));
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(rx) = this.pending_shutdown.as_mut() {
            return match Pin::new(rx).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(res)) => {
                    this.pending_shutdown = None;
                    if res.is_ok() {
                        this.shutdown_completed = true;
                    }
                    Poll::Ready(res)
                }
                Poll::Ready(Err(_)) => {
                    this.pending_shutdown = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "FiniteProto uplink failed before EOF confirmation",
                    )))
                }
            };
        }
        let Some(tx) = this.up_tx.as_ref() else {
            return if this.shutdown_completed {
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "FiniteProto uplink closed with error",
                )))
            };
        };
        let fut = this
            .pending_reserve
            .get_or_insert_with(|| Box::pin(tx.clone().reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.pending_reserve = None;
                this.up_tx = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "FiniteProto uplink failed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.pending_reserve = None;
                let (ack_tx, ack_rx) = oneshot::channel();
                permit.send(UpCmd::Eof(ack_tx));
                this.up_tx = None;
                this.pending_shutdown = Some(ack_rx);
                match Pin::new(this.pending_shutdown.as_mut().unwrap()).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(res)) => {
                        this.pending_shutdown = None;
                        if res.is_ok() {
                            this.shutdown_completed = true;
                        }
                        Poll::Ready(res)
                    }
                    Poll::Ready(Err(_)) => {
                        this.pending_shutdown = None;
                        Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "FiniteProto uplink failed before EOF confirmation",
                        )))
                    }
                }
            }
        }
    }
}

pub struct FiniteProtoOutbound {
    shared: Arc<FpClientShared>,
}

impl FiniteProtoOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let server_host = cfg
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("finiteproto '{}' missing server", cfg.tag))?;
        let server_port = cfg
            .server_port
            .filter(|&p| p > 0)
            .ok_or_else(|| anyhow::anyhow!("finiteproto '{}' missing server_port", cfg.tag))?;

        let client_id = non_empty_trimmed(cfg.client_id.as_deref())
            .or_else(|| non_empty_trimmed(cfg.username.as_deref()))
            .unwrap_or("")
            .to_string();
        let secret_hex = non_empty_trimmed(cfg.secret.as_deref())
            .or_else(|| non_empty_trimmed(cfg.password.as_deref()))
            .unwrap_or("");
        validate_finiteproto_v2_fields(&cfg.tag, &client_id, secret_hex, cfg.method.as_deref())?;

        let sec_vec = hex::decode(secret_hex)
            .with_context(|| format!("finiteproto '{}' invalid secret hex", cfg.tag))?;
        let secret_arr: [u8; 32] = sec_vec
            .try_into()
            .map_err(|_| anyhow::anyhow!("finiteproto '{}' secret must be 32 bytes", cfg.tag))?;

        if is_uuid_derived_secret(&secret_arr, &client_id)
            || cfg
                .uuid
                .as_deref()
                .is_some_and(|u| is_uuid_derived_secret(&secret_arr, u))
        {
            bail!(
                "finiteproto '{}' legacy UUID-derived secret rejected; v2 random secret required",
                cfg.tag
            );
        }

        let mut http_path = non_empty_trimmed(cfg.path.as_deref())
            .or_else(|| {
                non_empty_trimmed(
                    cfg.transport
                        .as_ref()
                        .and_then(|t| t.as_config())
                        .and_then(|c| c.path.as_deref()),
                )
            })
            .unwrap_or("/cdn-bridge")
            .to_string();
        if !http_path.starts_with('/') {
            http_path.insert(0, '/');
        }
        if http_path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            bail!(
                "finiteproto '{}' invalid HTTP path '{}'",
                cfg.tag,
                http_path
            );
        }
        let sign_path = http_path
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(&http_path)
            .to_string();

        let raw_host = non_empty_trimmed(cfg.host.as_deref())
            .or_else(|| {
                cfg.transport
                    .as_ref()
                    .and_then(|t| t.as_config())
                    .and_then(|c| c.host.0.iter().find_map(|h| non_empty_trimmed(Some(h))))
            })
            .or_else(|| non_empty_trimmed(cfg.tls.as_ref().and_then(|t| t.server_name.as_deref())))
            .unwrap_or(server_host);
        if raw_host.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            bail!("finiteproto '{}' invalid HTTP Host '{}'", cfg.tag, raw_host);
        }
        // RFC 9110 §7.2: bare IPv6 literals must be bracketed in the HTTP/1.1 Host header.
        let http_host = if raw_host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{raw_host}]")
        } else {
            raw_host.to_string()
        };

        let configured_method = FpMethodMode::parse(cfg.method.as_deref())?;
        let initial_method_state = if configured_method == FpMethodMode::Auto {
            pack_method_state(FpMethodMode::Post, false)
        } else {
            pack_method_state(configured_method, true)
        };

        // Unconditionally enforce HTTP/1.1 ALPN when TLS is enabled (FiniteProto speaks
        // strictly HTTP/1.1 keep-alive; offering h2 causes CDN PROTOCOL_ERROR disconnects).
        let tls_adjusted: Option<TlsConfig> = cfg.tls.as_ref().map(|t| {
            let mut copy = t.clone();
            if copy.enabled {
                copy.alpn.0 = vec!["http/1.1".to_string()];
            }
            copy
        });
        let security = StreamSecurity::from_config(
            tls_adjusted.as_ref(),
            server_host,
            &StreamTransport::None,
        )?;

        Ok(Self {
            shared: Arc::new(FpClientShared {
                tag: cfg.tag.clone(),
                server: TargetAddr::from_host_port(server_host, server_port),
                http_host,
                http_path,
                sign_path,
                client_id,
                secret: FpSecret(secret_arr),
                security,
                dial_opts,
                configured_method,
                method_state: AtomicU8::new(initial_method_state),
                pool: AsyncMutex::new(VecDeque::new()),
            }),
        })
    }
}

fn format_target_spec(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Ip(sa) => sa.to_string(),
        TargetAddr::Domain(host, port) => {
            let inner = host.trim().trim_start_matches('[').trim_end_matches(']');
            if inner.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{inner}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }
    }
}

impl Outbound for FiniteProtoOutbound {
    fn tag(&self) -> &str {
        &self.shared.tag
    }

    fn kind(&self) -> &'static str {
        "FiniteProto"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let target_spec = format_target_spec(target);
            let mut open_id = [0u8; 16];
            random_bytes(&mut open_id)?;
            open_id[0] |= 0x01;

            let open_resp = self
                .shared
                .rpc(FP_OP_OPEN, 0, &open_id, 0, 0, 0, 0, target_spec.as_bytes())
                .await
                .with_context(|| {
                    format!(
                        "finiteproto '{}' OPEN {} failed",
                        self.shared.tag, target_spec
                    )
                })?;
            if open_resp.status != FP_STATUS_OK {
                bail!(
                    "finiteproto '{}' OPEN {} rejected with status {}",
                    self.shared.tag,
                    target_spec,
                    open_resp.status
                );
            }
            Ok(Box::new(FiniteProtoStream::new(
                Arc::clone(&self.shared),
                open_resp.sid,
            )) as ProxyStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            bail!(
                "finiteproto '{}' does not support UDP transport",
                self.shared.tag
            )
        })
    }

    fn on_network_change(&self) {
        let shared = Arc::clone(&self.shared);
        if shared.configured_method == FpMethodMode::Auto {
            shared.store_method_state(FpMethodMode::Post, false);
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                shared.clear_pool().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const TEST_SECRET_HEX: &str =
        "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01";

    fn decode_test_secret() -> [u8; 32] {
        hex::decode(TEST_SECRET_HEX).unwrap().try_into().unwrap()
    }

    /// Minimal wire-accurate FP01 mock server supporting all HTTP methods (POST/PUT/GET/HEAD/OPTIONS/DELETE),
    /// strict HMAC-SHA256 verification, optional simulated CDN 405 rejection of specific methods, and echo payload.
    async fn spawn_mock_fp_server(
        reject_methods: Vec<String>,
        use_chunked: bool,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = decode_test_secret();

        let h = tokio::spawn(async move {
            use std::collections::HashMap;
            type MockSessionMap = Arc<AsyncMutex<HashMap<[u8; 16], (Vec<u8>, bool)>>>;
            let sessions: MockSessionMap = Arc::new(AsyncMutex::new(HashMap::new()));

            while let Ok((stream, _)) = listener.accept().await {
                let reject = reject_methods.clone();
                let sessions = Arc::clone(&sessions);
                tokio::spawn(async move {
                    let mut conn = BufferedConn::new(Box::new(stream));
                    loop {
                        let Ok(req_line) = conn.read_line(MAX_HTTP_LINE_LEN).await else {
                            break;
                        };
                        let parts: Vec<&str> = req_line.split_whitespace().collect();
                        if parts.len() < 2 {
                            break;
                        }
                        let method = parts[0].to_string();
                        let raw_target = parts[1].to_string();
                        let path_only = raw_target
                            .split_once('?')
                            .map(|(p, _)| p)
                            .unwrap_or(&raw_target)
                            .to_string();

                        let mut content_len = 0usize;
                        let mut auth = String::new();
                        let mut x_fp_data = String::new();
                        loop {
                            let Ok(line) = conn.read_line(MAX_HTTP_LINE_LEN).await else {
                                return;
                            };
                            if line.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                let v = v.trim();
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.parse().unwrap_or(0);
                                } else if k.eq_ignore_ascii_case("x-fp-auth") {
                                    auth = v.to_string();
                                } else if k.eq_ignore_ascii_case("x-fp-data") {
                                    x_fp_data = v.to_string();
                                }
                            }
                        }

                        let wire_req = if content_len > 0 {
                            match conn.read_exact_bytes(content_len).await {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        } else if !x_fp_data.is_empty() {
                            match URL_SAFE_NO_PAD.decode(x_fp_data.as_bytes()) {
                                Ok(b) => b,
                                Err(_) => break,
                            }
                        } else {
                            Vec::new()
                        };

                        if reject.iter().any(|m| m.eq_ignore_ascii_case(&method)) {
                            let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = conn.stream.write_all(resp.as_bytes()).await;
                            break;
                        }

                        // Verify HMAC-SHA256 signature exactly like fp_server.rs
                        let ap: Vec<&str> = auth.split(':').collect();
                        assert_eq!(ap.len(), 4, "bad X-FP-Auth header: {auth}");
                        let body_sum: [u8; 32] = Sha256::digest(&wire_req).into();
                        let expected_sig = compute_fp_hmac_sig(
                            &secret, &method, &path_only, ap[0], ap[1], ap[2], &body_sum,
                        );
                        assert_eq!(hex::encode(expected_sig), ap[3], "HMAC mismatch");

                        assert!(wire_req.len() >= FP_REQ_HEADER_SIZE);
                        assert_eq!(&wire_req[0..4], FP_PROTO_MAGIC);
                        let op = wire_req[4];
                        let flags = wire_req[5];
                        let mut sid = [0u8; 16];
                        sid.copy_from_slice(&wire_req[6..22]);
                        let want_down = u64::from_be_bytes(wire_req[38..46].try_into().unwrap());
                        let max_down =
                            u32::from_be_bytes(wire_req[46..50].try_into().unwrap()) as usize;
                        let payload = &wire_req[FP_REQ_HEADER_SIZE..];

                        let mut resp_flags = 0u8;
                        let mut down_start = want_down;
                        let mut down_end = want_down;
                        let mut eof_off = 0u64;
                        let mut out_payload: Vec<u8> = Vec::new();

                        match op {
                            FP_OP_OPEN => {
                                sessions.lock().await.insert(sid, (Vec::new(), false));
                            }
                            FP_OP_UP => {
                                let mut map = sessions.lock().await;
                                if let Some((buf, eof)) = map.get_mut(&sid) {
                                    buf.extend_from_slice(payload);
                                    if (flags & FP_REQ_FLAG_EOF) != 0 {
                                        *eof = true;
                                    }
                                }
                            }
                            FP_OP_DOWN => {
                                // Wait briefly for uplink echo bytes or EOF
                                for _ in 0..30 {
                                    let map = sessions.lock().await;
                                    if let Some((buf, eof)) = map.get(&sid) {
                                        let avail = buf.len().saturating_sub(want_down as usize);
                                        if avail > 0 || *eof {
                                            let take = avail.min(max_down);
                                            if take > 0 {
                                                let s = want_down as usize;
                                                out_payload.extend_from_slice(&buf[s..s + take]);
                                                down_start = want_down;
                                                down_end = want_down + take as u64;
                                            }
                                            if *eof {
                                                resp_flags |= FP_RESP_FLAG_TARGET_EOF;
                                                eof_off = buf.len() as u64;
                                            }
                                            break;
                                        }
                                    } else {
                                        resp_flags |= FP_RESP_FLAG_SESSION_CLOSED;
                                        break;
                                    }
                                    drop(map);
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                            }
                            FP_OP_CLOSE => {
                                sessions.lock().await.remove(&sid);
                                resp_flags |= FP_RESP_FLAG_SESSION_CLOSED;
                            }
                            _ => {}
                        }

                        let mut rhdr = Vec::with_capacity(FP_RESP_HEADER_SIZE);
                        rhdr.extend_from_slice(FP_PROTO_MAGIC);
                        rhdr.push(FP_STATUS_OK);
                        rhdr.push(resp_flags);
                        rhdr.extend_from_slice(&sid);
                        rhdr.extend_from_slice(&0u64.to_be_bytes());
                        rhdr.extend_from_slice(&down_start.to_be_bytes());
                        rhdr.extend_from_slice(&down_end.to_be_bytes());
                        rhdr.extend_from_slice(&eof_off.to_be_bytes());
                        rhdr.extend_from_slice(&(out_payload.len() as u32).to_be_bytes());

                        if method.eq_ignore_ascii_case("HEAD") {
                            let hdr_b64 = URL_SAFE_NO_PAD.encode(&rhdr);
                            let data_line = if !out_payload.is_empty() {
                                format!("X-FP-Data: {}\r\n", URL_SAFE_NO_PAD.encode(&out_payload))
                            } else {
                                String::new()
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nX-FP-Version: {FP_PROTO_VERSION}\r\nX-FP-Resp: {hdr_b64}\r\n{data_line}Content-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            );
                            if conn.stream.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        } else if use_chunked {
                            let mut body = rhdr;
                            body.extend_from_slice(&out_payload);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nX-FP-Version: {FP_PROTO_VERSION}\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n",
                                body.len()
                            );
                            if conn.stream.write_all(resp.as_bytes()).await.is_err()
                                || conn.stream.write_all(&body).await.is_err()
                                || conn.stream.write_all(b"\r\n0\r\n\r\n").await.is_err()
                            {
                                break;
                            }
                        } else {
                            let total = rhdr.len() + out_payload.len();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nX-FP-Version: {FP_PROTO_VERSION}\r\nContent-Length: {total}\r\nConnection: keep-alive\r\n\r\n"
                            );
                            if conn.stream.write_all(resp.as_bytes()).await.is_err()
                                || conn.stream.write_all(&rhdr).await.is_err()
                                || (!out_payload.is_empty()
                                    && conn.stream.write_all(&out_payload).await.is_err())
                            {
                                break;
                            }
                        }
                        let _ = conn.stream.flush().await;
                    }
                });
            }
        });
        (addr, h)
    }

    fn make_test_cfg(addr: std::net::SocketAddr, method: &str) -> OutboundConfig {
        OutboundConfig {
            outbound_type: "finiteproto".to_string(),
            tag: format!("fp-{method}"),
            server: Some(addr.ip().to_string()),
            server_port: Some(addr.port()),
            client_id: Some("cid-test".to_string()),
            secret: Some(TEST_SECRET_HEX.to_string()),
            path: Some("/cdn-bridge".to_string()),
            host: Some("cdn.example.com".to_string()),
            method: Some(method.to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn e2e_all_http_methods_and_chunked_echo() {
        let (addr, srv) = spawn_mock_fp_server(vec![], false).await;
        for method in [
            "post", "put", "get", "head_get", "head", "options", "delete",
        ] {
            let ob = FiniteProtoOutbound::from_config(
                &make_test_cfg(addr, method),
                DialOptions::default(),
            )
            .unwrap();
            let target = TargetAddr::from_host_port("echo.example.com", 443);
            let mut stream = ob.dial_tcp(&target).await.unwrap();
            let payload: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload, "echo mismatch for method={method}");
        }
        srv.abort();

        // Also verify Transfer-Encoding: chunked responses
        let (addr2, srv2) = spawn_mock_fp_server(vec![], true).await;
        let ob =
            FiniteProtoOutbound::from_config(&make_test_cfg(addr2, "post"), DialOptions::default())
                .unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("chunked.example.com", 80))
            .await
            .unwrap();
        stream.write_all(b"chunked-finiteproto-ok").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"chunked-finiteproto-ok");
        srv2.abort();
    }

    #[tokio::test]
    async fn e2e_auto_mode_falls_back_when_cdn_rejects_post_get_head() {
        // CDN rejects POST, GET, and HEAD with 405 -> auto mode must lock onto OPTIONS
        let (addr, srv) = spawn_mock_fp_server(
            vec!["POST".to_string(), "GET".to_string(), "HEAD".to_string()],
            false,
        )
        .await;
        let ob =
            FiniteProtoOutbound::from_config(&make_test_cfg(addr, "auto"), DialOptions::default())
                .unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("auto.example.com", 443))
            .await
            .unwrap();
        stream.write_all(b"auto-fallback-payload").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"auto-fallback-payload");
        assert_eq!(ob.shared.load_method_state().0, FpMethodMode::Options);
        srv.abort();
    }

    #[test]
    fn rejects_legacy_uuid_derived_secret() {
        let uid = "11111111-2222-3333-4444-555555555555";
        let derived = Sha256::digest(format!("awgm-fp-v1:{uid}").as_bytes());
        let cfg = OutboundConfig {
            outbound_type: "finiteproto".to_string(),
            tag: "fp-legacy".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            uuid: Some(uid.to_string()),
            client_id: Some("cid1".to_string()),
            secret: Some(hex::encode(derived)),
            ..Default::default()
        };
        assert!(FiniteProtoOutbound::from_config(&cfg, DialOptions::default()).is_err());
    }

    #[tokio::test]
    async fn r1_hardening_headers_trailers_http10_plus_chunk_auto_limit_and_stale_pool() {
        // 1. Auto mode keeps upload chunks header-safe before locking, and after on_network_change()
        let (addr, srv) = spawn_mock_fp_server(vec![], false).await;
        let ob =
            FiniteProtoOutbound::from_config(&make_test_cfg(addr, "auto"), DialOptions::default())
                .unwrap();
        assert_eq!(ob.shared.effective_up_chunk_limit(), FP_UP_CHUNK_HEADER);
        ob.shared.store_method_state(FpMethodMode::Post, true);
        assert_eq!(ob.shared.effective_up_chunk_limit(), FP_UP_CHUNK_BODY);
        ob.on_network_change();
        assert_eq!(ob.shared.effective_up_chunk_limit(), FP_UP_CHUNK_HEADER);

        // 2. Stale keep-alive pool (>= 2 closed sockets) forces a fresh dial on retry
        let (s1, p1) = tokio::io::duplex(64);
        let (s2, p2) = tokio::io::duplex(64);
        drop(p1);
        drop(p2);
        {
            let mut pool = ob.shared.pool.lock().await;
            pool.push_back(BufferedConn::new(Box::new(s1)));
            pool.push_back(BufferedConn::new(Box::new(s2)));
        }
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("stale.example.com", 443))
            .await
            .unwrap();
        stream.write_all(b"after-stale-pool").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"after-stale-pool");
        srv.abort();

        // 3. Excess response headers (>= 64 without blank line) fail instead of poisoning pool
        let bad_hdr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_hdr_addr = bad_hdr_listener.local_addr().unwrap();
        let bad_hdr_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = bad_hdr_listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let mut resp = String::from("HTTP/1.1 200 OK\r\n");
                for i in 0..(MAX_HTTP_HEADERS + 2) {
                    resp.push_str(&format!("X-Pad-{i}: v\r\n"));
                }
                resp.push_str("Content-Length: 0\r\n\r\n");
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let ob_bad_hdr = FiniteProtoOutbound::from_config(
            &make_test_cfg(bad_hdr_addr, "post"),
            DialOptions::default(),
        )
        .unwrap();
        assert!(
            ob_bad_hdr
                .dial_tcp(&TargetAddr::from_host_port("x.example.com", 443))
                .await
                .is_err()
        );
        assert!(ob_bad_hdr.shared.pool.lock().await.is_empty());
        bad_hdr_srv.abort();

        // 4. Chunk size with leading '+' is rejected
        let plus_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plus_addr = plus_listener.local_addr().unwrap();
        let plus_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = plus_listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nX-FP-Version: 1\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nFP01\r\n0\r\n\r\n",
                    )
                    .await;
            }
        });
        let ob_plus = FiniteProtoOutbound::from_config(
            &make_test_cfg(plus_addr, "post"),
            DialOptions::default(),
        )
        .unwrap();
        assert!(
            ob_plus
                .dial_tcp(&TargetAddr::from_host_port("x.example.com", 443))
                .await
                .is_err()
        );
        plus_srv.abort();

        // 5. HTTP/1.0 response defaults to non-keep-alive (does not return socket to pool)
        let h10_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h10_addr = h10_listener.local_addr().unwrap();
        let h10_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = h10_listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let mut fp_resp = Vec::with_capacity(FP_RESP_HEADER_SIZE);
                fp_resp.extend_from_slice(FP_PROTO_MAGIC);
                fp_resp.push(FP_STATUS_OK);
                fp_resp.push(0);
                fp_resp.extend_from_slice(&[7u8; 16]); // sid
                fp_resp.extend_from_slice(&0u64.to_be_bytes()); // acked_up_offset
                fp_resp.extend_from_slice(&0u64.to_be_bytes()); // down_offset_start
                fp_resp.extend_from_slice(&0u64.to_be_bytes()); // down_offset_end
                fp_resp.extend_from_slice(&0u64.to_be_bytes()); // target_eof_offset
                fp_resp.extend_from_slice(&0u32.to_be_bytes()); // payload_len
                let hdr = format!(
                    "HTTP/1.0 200 OK\r\nX-FP-Version: 1\r\nContent-Length: {}\r\n\r\n",
                    fp_resp.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&fp_resp).await;
            }
        });
        let ob_h10 = FiniteProtoOutbound::from_config(
            &make_test_cfg(h10_addr, "post"),
            DialOptions::default(),
        )
        .unwrap();
        let sid = [7u8; 16];
        let _ = ob_h10
            .shared
            .rpc(FP_OP_DOWN, 0, &sid, 0, 0, 0, 0, &[])
            .await
            .unwrap();
        assert!(ob_h10.shared.pool.lock().await.is_empty());
        h10_srv.abort();

        // 6. Auto mode when CDN rejects POST+GET (allowing HEAD): must NOT brick on HeadGet; falls back cleanly to Options
        let (addr_ng, srv_ng) =
            spawn_mock_fp_server(vec!["POST".to_string(), "GET".to_string()], false).await;
        let ob_ng = FiniteProtoOutbound::from_config(
            &make_test_cfg(addr_ng, "auto"),
            DialOptions::default(),
        )
        .unwrap();
        let mut s_ng = ob_ng
            .dial_tcp(&TargetAddr::from_host_port("noget.example.com", 443))
            .await
            .unwrap();
        s_ng.write_all(b"post-and-get-blocked-ok").await.unwrap();
        s_ng.shutdown().await.unwrap();
        let mut got_ng = Vec::new();
        s_ng.read_to_end(&mut got_ng).await.unwrap();
        assert_eq!(got_ng, b"post-and-get-blocked-ok");
        assert_eq!(ob_ng.shared.load_method_state().0, FpMethodMode::Options);
        srv_ng.abort();

        // 7. Bare IPv6 server/host gets bracketed in HTTP/1.1 Host header
        let mut v6_cfg = make_test_cfg(addr, "post");
        v6_cfg.server = Some("2001:db8::1".to_string());
        v6_cfg.host = None;
        let ob_v6 = FiniteProtoOutbound::from_config(&v6_cfg, DialOptions::default()).unwrap();
        assert_eq!(ob_v6.shared.http_host, "[2001:db8::1]");

        // 8. Empty-string optional fields (`Some("")`) do not shadow username/password/tls.server_name/transport.path
        let mut empty_shadow = make_test_cfg(addr, "post");
        empty_shadow.client_id = Some("".to_string());
        empty_shadow.username = Some("user-fallback".to_string());
        empty_shadow.secret = Some("   ".to_string());
        empty_shadow.password = Some(TEST_SECRET_HEX.to_string());
        empty_shadow.host = Some("".to_string());
        empty_shadow.path = Some("".to_string());
        empty_shadow.tls = Some(TlsConfig {
            enabled: false,
            server_name: Some("front.example.net".to_string()),
            ..Default::default()
        });
        let ob_fb =
            FiniteProtoOutbound::from_config(&empty_shadow, DialOptions::default()).unwrap();
        assert_eq!(ob_fb.shared.client_id, "user-fallback");
        assert_eq!(ob_fb.shared.http_host, "front.example.net");
        assert_eq!(ob_fb.shared.http_path, "/cdn-bridge");

        // 9. TARGET_RESET on UP must immediately fail uplink and propagate error to shutdown() (R4 M1+M2)
        let rst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rst_addr = rst_listener.local_addr().unwrap();
        let rst_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = rst_listener.accept().await {
                tokio::spawn(async move {
                    let mut conn = BufferedConn::new(Box::new(stream));
                    while let Ok(req_line) = conn.read_line(MAX_HTTP_LINE_LEN).await {
                        if req_line.is_empty() {
                            break;
                        }
                        let mut cl = 0usize;
                        loop {
                            let Ok(hl) = conn.read_line(MAX_HTTP_LINE_LEN).await else {
                                return;
                            };
                            if hl.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = hl.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let Ok(body) = conn.read_exact_bytes(cl).await else {
                            break;
                        };
                        if body.len() < FP_REQ_HEADER_SIZE {
                            break;
                        }
                        let op = body[4];
                        let mut sid = [0u8; 16];
                        sid.copy_from_slice(&body[6..22]);
                        let flags = if op == FP_OP_UP {
                            FP_RESP_FLAG_TARGET_RESET
                        } else {
                            0
                        };
                        let mut fp_resp = Vec::with_capacity(FP_RESP_HEADER_SIZE);
                        fp_resp.extend_from_slice(FP_PROTO_MAGIC);
                        fp_resp.push(FP_STATUS_OK);
                        fp_resp.push(flags);
                        fp_resp.extend_from_slice(&sid);
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&0u32.to_be_bytes());
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nX-FP-Version: 1\r\nContent-Length: {}\r\n\r\n",
                            fp_resp.len()
                        );
                        if conn.stream.write_all(hdr.as_bytes()).await.is_err()
                            || conn.stream.write_all(&fp_resp).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        let ob_rst = FiniteProtoOutbound::from_config(
            &make_test_cfg(rst_addr, "post"),
            DialOptions::default(),
        )
        .unwrap();
        let mut s_rst = ob_rst
            .dial_tcp(&TargetAddr::from_host_port("reset.example.com", 443))
            .await
            .unwrap();
        let _ = s_rst.write_all(b"trigger-target-reset").await;
        assert!(
            s_rst.shutdown().await.is_err(),
            "shutdown() must report error after UP TARGET_RESET instead of silent Ok(())"
        );

        // 10. Calling read_to_end() directly after UP TARGET_RESET (without shutdown()) must return Err, not clean EOF (R5 M1)
        let mut s_rst_read = ob_rst
            .dial_tcp(&TargetAddr::from_host_port("reset-read.example.com", 443))
            .await
            .unwrap();
        let _ = s_rst_read.write_all(b"trigger-target-reset-read").await;
        let mut buf_rst = Vec::new();
        assert!(
            s_rst_read.read_to_end(&mut buf_rst).await.is_err(),
            "read_to_end() must surface UP TARGET_RESET error instead of silent clean EOF"
        );
        rst_srv.abort();

        // 11. Bare IPv6 literal wrapped in TargetAddr::Domain gets bracketed for FP_OP_OPEN (R5 L2)
        assert_eq!(
            format_target_spec(&TargetAddr::Domain("2001:db8::1".to_string(), 443)),
            "[2001:db8::1]:443"
        );
        assert_eq!(
            format_target_spec(&TargetAddr::Domain("[2001:db8::1]".to_string(), 443)),
            "[2001:db8::1]:443"
        );

        // 12. Server-initiated half-close (`TARGET_EOF`) finishes `read_to_end()` immediately
        // even while the client has NOT called `shutdown()` yet (regression for non-hanging half-close).
        let eof_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap();
        let eof_srv = tokio::spawn(async move {
            while let Ok((stream, _)) = eof_listener.accept().await {
                tokio::spawn(async move {
                    let mut conn = BufferedConn::new(Box::new(stream));
                    while let Ok(req_line) = conn.read_line(MAX_HTTP_LINE_LEN).await {
                        if req_line.is_empty() {
                            break;
                        }
                        let mut cl = 0usize;
                        loop {
                            let Ok(hl) = conn.read_line(MAX_HTTP_LINE_LEN).await else {
                                return;
                            };
                            if hl.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = hl.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let Ok(body) = conn.read_exact_bytes(cl).await else {
                            break;
                        };
                        if body.len() < FP_REQ_HEADER_SIZE {
                            break;
                        }
                        let op = body[4];
                        let mut sid = [0u8; 16];
                        sid.copy_from_slice(&body[6..22]);
                        let payload: &[u8] = if op == FP_OP_DOWN {
                            b"server-closes-first"
                        } else {
                            b""
                        };
                        let flags = if op == FP_OP_DOWN {
                            FP_RESP_FLAG_TARGET_EOF
                        } else {
                            0
                        };
                        let mut fp_resp = Vec::with_capacity(FP_RESP_HEADER_SIZE + payload.len());
                        fp_resp.extend_from_slice(FP_PROTO_MAGIC);
                        fp_resp.push(FP_STATUS_OK);
                        fp_resp.push(flags);
                        fp_resp.extend_from_slice(&sid);
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&0u64.to_be_bytes());
                        fp_resp.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                        fp_resp.extend_from_slice(&(payload.len() as u64).to_be_bytes());
                        fp_resp.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        fp_resp.extend_from_slice(payload);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nX-FP-Version: 1\r\nContent-Length: {}\r\n\r\n",
                            fp_resp.len()
                        );
                        if conn.stream.write_all(hdr.as_bytes()).await.is_err()
                            || conn.stream.write_all(&fp_resp).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        let ob_eof = FiniteProtoOutbound::from_config(
            &make_test_cfg(eof_addr, "post"),
            DialOptions::default(),
        )
        .unwrap();
        let mut s_eof = ob_eof
            .dial_tcp(&TargetAddr::from_host_port("halfclose.example.com", 443))
            .await
            .unwrap();
        let mut got_eof = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s_eof.read_to_end(&mut got_eof))
            .await
            .expect("server-initiated TARGET_EOF must not hang while uplink is open")
            .unwrap();
        assert_eq!(got_eof, b"server-closes-first");
        eof_srv.abort();
    }
}
