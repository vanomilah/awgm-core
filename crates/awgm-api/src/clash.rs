use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use socket2::{SockRef, TcpKeepalive};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast};

use awgm_outbound::OutboundRegistry;
use awgm_proto::config::ClashApiConfig;
use awgm_proto::{EndpointSwapSpec, LogBroadcaster, StatsRegistry};
use awgm_router::Router;
use zeroize::{Zeroize, Zeroizing};

use crate::autolist_api::{
    handle_add_autolist, handle_clear_autolist, handle_delete_autolist, handle_get_autolist,
};
#[cfg(feature = "scout")]
use crate::scout_api::ScoutController;

const MAX_API_HEADER_BYTES: usize = 32_768;
const MAX_API_BODY_BYTES: usize = 65_536;
#[cfg(feature = "scout")]
const MAX_SCOUT_API_BODY_BYTES: usize = 512 * 1024;
const MAX_WS_CLIENT_FRAME_BYTES: usize = 65_536;
const MAX_CONCURRENT_API_CONNS: usize = 64;
const API_READ_TIMEOUT: Duration = Duration::from_secs(10);
const API_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_LOGS_PING_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(feature = "scout")]
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn enable_api_keepalive(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    let ka = ka.with_retries(3);
    let _ = sock.set_tcp_keepalive(&ka);
}

pub struct ClashApiState {
    pub version: String,
    pub secret: Option<String>,
    pub outbounds: Arc<OutboundRegistry>,
    pub router: Arc<Router>,
    pub stats: Arc<StatsRegistry>,
    pub logs: LogBroadcaster,
    #[cfg(feature = "scout")]
    pub(crate) scout: Arc<ScoutController>,
}

impl ClashApiState {
    /// Constructs a `ClashApiState` with all feature-gated internal controllers initialized,
    /// keeping `awgm-api`'s `scout` Cargo feature strictly additive under feature unification.
    pub fn new(
        version: String,
        secret: Option<String>,
        outbounds: Arc<OutboundRegistry>,
        router: Arc<Router>,
        stats: Arc<StatsRegistry>,
        logs: LogBroadcaster,
    ) -> Self {
        Self {
            version,
            secret,
            outbounds,
            router,
            stats,
            logs,
            #[cfg(feature = "scout")]
            scout: Arc::new(ScoutController::new()),
        }
    }
}

pub struct ClashApiServer {
    listen_addr: SocketAddr,
    state: Arc<ClashApiState>,
}

impl ClashApiServer {
    pub fn from_config(cfg: &ClashApiConfig, state: Arc<ClashApiState>) -> Result<Option<Self>> {
        let Some(ctrl) = cfg.external_controller.as_deref() else {
            return Ok(None);
        };
        let trimmed = ctrl.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let listen_addr: SocketAddr = if trimmed.starts_with(':') {
            format!("0.0.0.0{trimmed}")
        } else {
            trimmed.to_string()
        }
        .parse()
        .with_context(|| format!("invalid clash_api external_controller '{trimmed}'"))?;

        Ok(Some(Self { listen_addr, state }))
    }

    pub async fn run(self) -> Result<()> {
        let listener = TcpListener::bind(self.listen_addr)
            .await
            .with_context(|| format!("bind Clash API on {}", self.listen_addr))?;
        log::info!("Clash API listening on http://{}", self.listen_addr);

        let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_API_CONNS));
        const RESP_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
            Content-Type: application/json; charset=utf-8\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Content-Length: 49\r\n\
            Connection: close\r\n\r\n\
            {\"message\":\"too many concurrent API connections\"}";
        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset => continue,
                    _ => {
                        log::warn!("Clash API accept error: {e}; retrying");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let _ = stream.set_nodelay(true);
            enable_api_keepalive(&stream);
            let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                // Non-blocking best-effort 503 so slow peers can never stall the accept loop.
                let _ = stream.try_write(RESP_503);
                continue;
            };
            let st = Arc::clone(&self.state);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = handle_http_conn(stream, st).await;
            });
        }
    }
}

#[derive(Deserialize)]
struct SelectBody {
    name: String,
}

#[derive(Serialize)]
struct VersionResp<'a> {
    version: &'a str,
    meta: bool,
    premium: bool,
}

#[derive(Serialize)]
struct TrafficSample {
    up: u64,
    down: u64,
}

fn ct_eq_str(actual: &str, expected: &str) -> bool {
    let a = actual.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn verify_bearer_secret(auth_header: Option<&str>, secret: &str) -> bool {
    auth_header
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|tok| ct_eq_str(tok, secret))
}

fn verify_api_secret(
    auth_header: Option<&str>,
    awgm_token: Option<&str>,
    query_token: Option<&str>,
    secret: &str,
) -> bool {
    verify_bearer_secret(auth_header, secret)
        || awgm_token.is_some_and(|tok| ct_eq_str(tok, secret))
        || query_token.is_some_and(|tok| ct_eq_str(tok, secret))
}

fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(sec_websocket_key.trim().as_bytes());
    sha.update(WS_GUID.as_bytes());
    let digest = sha.finalize();
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn log_level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "debug" | "trace" => 0,
        "info" => 1,
        "warning" | "warn" => 2,
        "error" | "fatal" => 3,
        "silent" | "off" => 4,
        _ => 1,
    }
}

fn extract_proxy_delay_name(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/proxies/")?.strip_suffix("/delay")?;
    if inner.is_empty() {
        return None;
    }
    Some(percent_decode_path(inner))
}

fn extract_group_delay_name(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/group/")?.strip_suffix("/delay")?;
    if inner.is_empty() {
        return None;
    }
    Some(percent_decode_path(inner))
}

fn extract_endpoint_swap_tag(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/endpoints/")?.strip_suffix("/swap")?;
    if inner.is_empty() || inner.contains('/') {
        return None;
    }
    Some(percent_decode_path(inner))
}

fn extract_autolist_target(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/autolist/")?;
    if inner.is_empty() || inner.contains('/') {
        return None;
    }
    Some(percent_decode_path(inner))
}

#[cfg(feature = "desync")]
fn extract_desync_tag(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/desync/")?;
    if inner.is_empty() || inner.contains('/') || inner == "status" || inner == "cache" {
        return None;
    }
    Some(percent_decode_path(inner))
}

#[cfg(feature = "desync")]
fn extract_desync_cache_tag(path: &str) -> Option<String> {
    let inner = path.strip_prefix("/v1/desync/")?.strip_suffix("/cache")?;
    if inner.is_empty() || inner.contains('/') {
        return None;
    }
    Some(percent_decode_path(inner))
}

/// Reallocation-safe zeroizing byte buffer: wipes old heap allocations before growing
/// and wipes vacated tail bytes whenever prefix bytes are consumed.
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn push_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let needed = self.0.len().saturating_add(data.len());
        if needed > self.0.capacity() {
            let new_cap = needed.max(self.0.capacity().saturating_mul(2)).max(64);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = next;
        }
        self.0.extend_from_slice(data);
    }

    fn consume_prefix(&mut self, n: usize) {
        let len = self.0.len();
        let shift = n.min(len);
        if shift == 0 {
            return;
        }
        self.0.copy_within(shift..len, 0);
        let new_len = len - shift;
        self.0[new_len..len].zeroize();
        self.0.truncate(new_len);
    }

    fn zeroize_all(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

const MAX_CHUNK_LINE_BYTES: usize = 8192;
const MAX_CHUNK_TRAILER_BYTES: usize = 8192;

enum ChunkReadError {
    Malformed,
    TooLarge,
    Closed,
}

#[allow(clippy::too_many_arguments)]
async fn read_more_chunked(
    stream: &mut TcpStream,
    raw: &mut ZeroizingBuf,
    pos: &mut usize,
    tmp: &mut [u8],
    max_raw: usize,
    total_raw: &mut usize,
    max_total_raw: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<(), ChunkReadError> {
    if *pos > 0 {
        raw.consume_prefix(*pos);
        *pos = 0;
    }
    if raw.len() >= max_raw || *total_raw >= max_total_raw {
        return Err(ChunkReadError::TooLarge);
    }
    let want = tmp
        .len()
        .min(max_raw - raw.len())
        .min(max_total_raw - *total_raw);
    let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp[..want])).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Err(ChunkReadError::Closed),
    };
    *total_raw = total_raw.saturating_add(n);
    raw.push_slice(&tmp[..n]);
    Ok(())
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    mut raw: ZeroizingBuf,
    max_body: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<ZeroizingBuf, ChunkReadError> {
    let max_raw = max_body.saturating_add(65_536);
    let max_total_raw = max_body.saturating_mul(2).saturating_add(65_536);
    let mut total_raw = raw.len();
    if raw.len() > max_raw || total_raw > max_total_raw {
        return Err(ChunkReadError::TooLarge);
    }
    let mut out = ZeroizingBuf::with_capacity(4096);
    let mut tmp = Zeroizing::new(vec![0u8; 4096]);
    let mut pos = 0usize;

    loop {
        // Locate chunk-size line ending in CRLF with O(N) rolling scan and strict line cap.
        let mut scan_off = 0usize;
        let line_end = loop {
            let slice = &raw.as_slice()[pos..];
            if let Some(rel) = slice[scan_off..].windows(2).position(|w| w == b"\r\n") {
                let abs_rel = scan_off + rel;
                if abs_rel > MAX_CHUNK_LINE_BYTES {
                    return Err(ChunkReadError::TooLarge);
                }
                break pos + abs_rel;
            }
            if slice.len() > MAX_CHUNK_LINE_BYTES + 2 {
                return Err(ChunkReadError::TooLarge);
            }
            scan_off = slice.len().saturating_sub(1);
            read_more_chunked(
                stream,
                &mut raw,
                &mut pos,
                &mut tmp,
                max_raw,
                &mut total_raw,
                max_total_raw,
                deadline,
            )
            .await?;
        };
        let size_line = std::str::from_utf8(&raw.as_slice()[pos..line_end])
            .map_err(|_| ChunkReadError::Malformed)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ChunkReadError::Malformed);
        }
        let chunk_len_u64 =
            u64::from_str_radix(size_hex, 16).map_err(|_| ChunkReadError::Malformed)?;
        if chunk_len_u64 > (max_body - out.len()) as u64 {
            return Err(ChunkReadError::TooLarge);
        }
        let chunk_len = chunk_len_u64 as usize;
        pos = line_end + 2;

        if chunk_len == 0 {
            // Consume optional trailer headers terminated by an empty CRLF line (bounded + O(N)).
            let mut trailer_scan_off = 0usize;
            loop {
                let slice = &raw.as_slice()[pos..];
                if slice.starts_with(b"\r\n") {
                    return Ok(out);
                }
                if let Some(rel) = slice[trailer_scan_off..]
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    if trailer_scan_off + rel > MAX_CHUNK_TRAILER_BYTES {
                        return Err(ChunkReadError::TooLarge);
                    }
                    return Ok(out);
                }
                if slice.len() > MAX_CHUNK_TRAILER_BYTES + 4 {
                    return Err(ChunkReadError::TooLarge);
                }
                trailer_scan_off = slice.len().saturating_sub(3);
                read_more_chunked(
                    stream,
                    &mut raw,
                    &mut pos,
                    &mut tmp,
                    max_raw,
                    &mut total_raw,
                    max_total_raw,
                    deadline,
                )
                .await?;
            }
        }

        // Ensure `chunk_len + 2` (data + trailing CRLF) are available.
        while raw.len() - pos < chunk_len + 2 {
            read_more_chunked(
                stream,
                &mut raw,
                &mut pos,
                &mut tmp,
                max_raw,
                &mut total_raw,
                max_total_raw,
                deadline,
            )
            .await?;
        }
        if &raw.as_slice()[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(ChunkReadError::Malformed);
        }
        out.push_slice(&raw.as_slice()[pos..pos + chunk_len]);
        pos += chunk_len + 2;
        if pos >= 4096 {
            raw.consume_prefix(pos);
            pos = 0;
        }
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_http_tchar)
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<ClashApiState>) -> Result<()> {
    let mut buf = ZeroizingBuf::with_capacity(4096);
    let header_deadline = tokio::time::Instant::now() + API_READ_TIMEOUT;
    let mut hdr_tmp = Zeroizing::new([0u8; 2048]);
    let mut hdr_scan_off = 0usize;
    let header_end = loop {
        if let Some(rel) = buf.as_slice()[hdr_scan_off..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            break hdr_scan_off + rel;
        }
        if buf.len() > MAX_API_HEADER_BYTES {
            write_json(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                r#"{"message":"headers too large"}"#,
            )
            .await?;
            return Ok(());
        }
        hdr_scan_off = buf.len().saturating_sub(3);
        let n = match tokio::time::timeout_at(header_deadline, stream.read(&mut *hdr_tmp)).await {
            Ok(Ok(n)) => n,
            _ => return Ok(()),
        };
        if n == 0 {
            return Ok(());
        }
        buf.push_slice(&hdr_tmp[..n]);
    };
    hdr_tmp.zeroize();

    if header_end > MAX_API_HEADER_BYTES {
        drop(buf);
        write_json(
            &mut stream,
            431,
            "Request Header Fields Too Large",
            r#"{"message":"headers too large"}"#,
        )
        .await?;
        return Ok(());
    }

    let parsed_head = {
        let head_res: Result<_, ()> = (|| {
            let head = std::str::from_utf8(&buf.as_slice()[..header_end]).map_err(|_| ())?;
            let mut lines = head.split("\r\n");
            let req_line = lines.next().ok_or(())?;
            if req_line.is_empty() || req_line.contains(['\r', '\n']) {
                return Err(());
            }
            let mut parts = req_line.split(' ');
            let method = parts.next().ok_or(())?;
            let raw_target = parts.next().ok_or(())?;
            let version = parts.next().ok_or(())?;
            if parts.next().is_some()
                || !is_http_token(method)
                || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
                || !(raw_target.starts_with('/')
                    || (method.eq_ignore_ascii_case("OPTIONS") && raw_target == "*"))
                || raw_target.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err(());
            }
            let is_http_10 = version == "HTTP/1.0";
            let (raw_path, raw_query) = match raw_target.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (raw_target, None),
            };

            let mut content_len: Option<u64> = None;
            let mut bad_content_len = false;
            let mut te_chunked = false;
            let mut te_unsupported = false;
            let mut host_count: usize = 0;
            let mut auth_header: Option<Zeroizing<String>> = None;
            let mut awgm_token_header: Option<Zeroizing<String>> = None;
            let mut last_event_id: Option<u64> = None;
            let mut upgrade_ws = false;
            let mut connection_upgrade = false;
            let mut ws_key: Option<String> = None;
            let mut ws_version: Option<String> = None;
            for line in lines {
                if line.contains(['\r', '\n']) {
                    return Err(());
                }
                let Some((k, v)) = line.split_once(':') else {
                    return Err(());
                };
                if !is_http_token(k) || v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                    return Err(());
                }
                let val = trim_http_ows(v);
                if k.eq_ignore_ascii_case("content-length") {
                    for item in val.split(',') {
                        let t = trim_http_ows(item);
                        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                            bad_content_len = true;
                            break;
                        }
                        match t.parse::<u64>() {
                            Ok(parsed) => match content_len {
                                None => content_len = Some(parsed),
                                Some(prev) if prev == parsed => {}
                                Some(_) => {
                                    bad_content_len = true;
                                    break;
                                }
                            },
                            Err(_) => {
                                bad_content_len = true;
                                break;
                            }
                        }
                    }
                } else if k.eq_ignore_ascii_case("transfer-encoding") {
                    let mut saw_any = false;
                    for tok in val.split(',').map(trim_http_ows).filter(|s| !s.is_empty()) {
                        saw_any = true;
                        if tok.eq_ignore_ascii_case("chunked") && !te_chunked {
                            te_chunked = true;
                        } else {
                            te_unsupported = true;
                        }
                    }
                    if !saw_any {
                        te_unsupported = true;
                    }
                } else if k.eq_ignore_ascii_case("host") {
                    host_count += 1;
                } else if k.eq_ignore_ascii_case("authorization") {
                    auth_header = Some(Zeroizing::new(val.to_string()));
                } else if k.eq_ignore_ascii_case("x-awgm-token") {
                    if !val.is_empty() {
                        awgm_token_header = Some(Zeroizing::new(val.to_string()));
                    }
                } else if k.eq_ignore_ascii_case("last-event-id") {
                    last_event_id = val.parse::<u64>().ok();
                } else if k.eq_ignore_ascii_case("upgrade") {
                    if val.eq_ignore_ascii_case("websocket") {
                        upgrade_ws = true;
                    }
                } else if k.eq_ignore_ascii_case("connection") {
                    if val
                        .split(',')
                        .any(|tok| trim_http_ows(tok).eq_ignore_ascii_case("upgrade"))
                    {
                        connection_upgrade = true;
                    }
                } else if k.eq_ignore_ascii_case("sec-websocket-key") {
                    if !val.is_empty() {
                        ws_key = Some(val.to_string());
                    }
                } else if k.eq_ignore_ascii_case("sec-websocket-version") {
                    ws_version = Some(val.to_string());
                }
            }
            // RFC 9112 §3.2: HTTP/1.1 requests MUST contain exactly one Host header;
            // duplicate Host headers are invalid on both HTTP/1.0 and HTTP/1.1.
            if host_count > 1 || (!is_http_10 && host_count == 0) {
                return Err(());
            }
            // Defer query decoding until after header validation succeeds so `?token=`
            // is never decoded into an unzeroized map on malformed requests.
            let mut query = raw_query.map(parse_query).unwrap_or_default();
            let query_token = query.remove("token").map(Zeroizing::new);
            Ok((
                method.to_string(),
                raw_path.to_string(),
                is_http_10,
                query,
                query_token,
                content_len,
                bad_content_len,
                te_chunked,
                te_unsupported,
                auth_header,
                awgm_token_header,
                last_event_id,
                upgrade_ws,
                connection_upgrade,
                ws_key,
                ws_version,
            ))
        })();
        head_res
    };
    let Ok((
        method_owned,
        path_owned,
        is_http_10,
        query,
        query_token,
        content_len,
        bad_content_len,
        te_chunked,
        te_unsupported,
        auth_header,
        awgm_token_header,
        last_event_id,
        upgrade_ws,
        connection_upgrade,
        ws_key,
        ws_version,
    )) = parsed_head
    else {
        drop(buf);
        write_json(
            &mut stream,
            400,
            "Bad Request",
            r#"{"message":"malformed HTTP request"}"#,
        )
        .await?;
        return Ok(());
    };

    // Reject invalid/conflicting Content-Length, Transfer-Encoding on HTTP/1.0, or combined
    // Transfer-Encoding + Content-Length (RFC 9112 §6.1/§6.3) BEFORE OPTIONS/WebSocket dispatch
    // to prevent proxy framing desync.
    if bad_content_len
        || (is_http_10 && (te_chunked || te_unsupported))
        || (content_len.is_some() && (te_chunked || te_unsupported))
    {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_json(
            &mut stream,
            400,
            "Bad Request",
            r#"{"message":"invalid Content-Length or Transfer-Encoding"}"#,
        )
        .await?;
        return Ok(());
    }
    if te_unsupported {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_json(
            &mut stream,
            501,
            "Not Implemented",
            r#"{"message":"unsupported Transfer-Encoding"}"#,
        )
        .await?;
        return Ok(());
    }

    if method_owned.eq_ignore_ascii_case("OPTIONS") {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_empty(&mut stream, 204, "No Content").await?;
        return Ok(());
    }

    // Verify Bearer secret, `X-Awgm-Token`, or `?token=` BEFORE reading body or upgrading WebSocket
    if let Some(secret) = state.secret.as_deref().filter(|s| !s.is_empty())
        && !verify_api_secret(
            auth_header.as_deref().map(String::as_str),
            awgm_token_header.as_deref().map(String::as_str),
            query_token.as_deref().map(String::as_str),
            secret,
        )
    {
        drop(auth_header);
        drop(awgm_token_header);
        drop(query_token);
        drop(buf);
        write_json(
            &mut stream,
            401,
            "Unauthorized",
            r#"{"message":"Unauthorized"}"#,
        )
        .await?;
        return Ok(());
    }
    drop(auth_header);
    drop(awgm_token_header);
    drop(query_token);

    let is_ws_request = !is_http_10
        && method_owned == "GET"
        && upgrade_ws
        && connection_upgrade
        && ws_key.is_some();
    if is_ws_request {
        if te_chunked || content_len.is_some_and(|n| n > 0) {
            drop(buf);
            write_json(
                &mut stream,
                400,
                "Bad Request",
                r#"{"message":"WebSocket upgrade request must not carry a body"}"#,
            )
            .await?;
            return Ok(());
        }
        if ws_version.as_deref() != Some("13") {
            drop(buf);
            let body = r#"{"message":"Sec-WebSocket-Version 13 required"}"#;
            let resp = format!(
                "HTTP/1.1 426 Upgrade Required\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 Content-Type: application/json; charset=utf-8\r\n\
                 Access-Control-Allow-Origin: *\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tokio::time::timeout(API_WRITE_TIMEOUT, async {
                stream.write_all(resp.as_bytes()).await?;
                stream.flush().await
            })
            .await;
            return Ok(());
        }
        let leftover = buf.as_slice()[header_end + 4..].to_vec();
        drop(buf);
        let key = ws_key.unwrap_or_default();
        return handle_ws_route(stream, &key, leftover, &path_owned, &query, state).await;
    }

    #[cfg(feature = "scout")]
    let max_body = if method_owned == "POST" && path_owned == "/v1/scout/start" {
        MAX_SCOUT_API_BODY_BYTES
    } else {
        MAX_API_BODY_BYTES
    };
    #[cfg(not(feature = "scout"))]
    let max_body = MAX_API_BODY_BYTES;

    if let Some(cl) = content_len
        && cl > max_body as u64
    {
        drop(buf);
        let msg = serde_json::json!({
            "message": format!("request body exceeds {} KiB limit", max_body / 1024)
        })
        .to_string();
        write_json(&mut stream, 413, "Payload Too Large", &msg).await?;
        return Ok(());
    }

    let body_deadline = tokio::time::Instant::now() + API_READ_TIMEOUT;
    let mut body: ZeroizingBuf = if te_chunked {
        // Immediately wipe raw HTTP request headers (auth tokens) in-place before awaiting chunk reads.
        buf.consume_prefix(header_end + 4);
        match read_chunked_body(&mut stream, buf, max_body, body_deadline).await {
            Ok(decoded) => decoded,
            Err(ChunkReadError::TooLarge) => {
                let msg = serde_json::json!({
                    "message": format!("request body exceeds {} KiB limit", max_body / 1024)
                })
                .to_string();
                write_json(&mut stream, 413, "Payload Too Large", &msg).await?;
                return Ok(());
            }
            Err(ChunkReadError::Malformed) => {
                write_json(
                    &mut stream,
                    400,
                    "Bad Request",
                    r#"{"message":"malformed chunked request body"}"#,
                )
                .await?;
                return Ok(());
            }
            Err(ChunkReadError::Closed) => return Ok(()),
        }
    } else {
        let expected_len = content_len.unwrap_or(0) as usize;
        // Cap initial capacity to 8 KiB so unbacked `Content-Length` headers cannot OOM 64 MiB MIPS
        // routers (`ZeroizingBuf::push_slice` zeroizes old buffers safely on growth).
        let mut body = ZeroizingBuf::with_capacity(expected_len.min(8192));
        let leftover = &buf.as_slice()[header_end + 4..];
        let take = leftover.len().min(expected_len);
        body.push_slice(&leftover[..take]);
        drop(buf);
        if body.len() < expected_len {
            let mut tmp = Zeroizing::new(vec![0u8; (expected_len - body.len()).min(8192)]);
            while body.len() < expected_len {
                let want = (expected_len - body.len()).min(tmp.len());
                let n = match tokio::time::timeout_at(body_deadline, stream.read(&mut tmp[..want]))
                    .await
                {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => return Ok(()),
                };
                body.push_slice(&tmp[..n]);
            }
        }
        body
    };
    let method = method_owned.as_str();
    let path = path_owned.as_str();

    if method == "GET"
        && let Some(name) = extract_proxy_delay_name(path)
    {
        drop(body);
        if state.outbounds.get(&name).is_none() {
            write_json(
                &mut stream,
                404,
                "Not Found",
                r#"{"message":"Proxy not found"}"#,
            )
            .await?;
            return Ok(());
        }
        let url = query
            .get("url")
            .map(|s| s.as_str())
            .unwrap_or("http://www.gstatic.com/generate_204");
        if let Err(e) = awgm_outbound::validate_public_probe_url(url) {
            let payload = serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
            write_json(&mut stream, 400, "Bad Request", &payload).await?;
            return Ok(());
        }
        let timeout_ms = query
            .get("timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5000);
        match state
            .outbounds
            .test_public_delay(&name, url, timeout_ms)
            .await
        {
            Ok(delay) => {
                let payload = serde_json::to_string(&serde_json::json!({ "delay": delay }))?;
                write_json(&mut stream, 200, "OK", &payload).await?;
            }
            Err(e) => {
                let payload =
                    serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                write_json(&mut stream, 504, "Gateway Timeout", &payload).await?;
            }
        }
        return Ok(());
    }

    if method == "GET"
        && let Some(name) = extract_group_delay_name(path)
    {
        drop(body);
        let Some(snap) = state.outbounds.snapshot_one(&name) else {
            write_json(
                &mut stream,
                404,
                "Not Found",
                r#"{"message":"Group not found"}"#,
            )
            .await?;
            return Ok(());
        };
        let Some(members) = snap.all.filter(|m| !m.is_empty()) else {
            write_json(
                &mut stream,
                400,
                "Bad Request",
                r#"{"message":"Proxy is not a group"}"#,
            )
            .await?;
            return Ok(());
        };
        let url = query
            .get("url")
            .cloned()
            .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
        if let Err(e) = awgm_outbound::validate_public_probe_url(&url) {
            let payload = serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
            write_json(&mut stream, 400, "Bad Request", &payload).await?;
            return Ok(());
        }
        let timeout_ms = query
            .get("timeout")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5000);
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut join_set = tokio::task::JoinSet::new();
        for member in members {
            let outbounds = Arc::clone(&state.outbounds);
            let sem_c = Arc::clone(&sem);
            let url_c = url.clone();
            join_set.spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return (member, None);
                };
                let res = outbounds
                    .test_public_delay(&member, &url_c, timeout_ms)
                    .await
                    .ok();
                (member, res)
            });
        }
        let mut results = std::collections::BTreeMap::new();
        let outer_deadline = tokio::time::Instant::now()
            + Duration::from_millis(timeout_ms.clamp(100, 60_000))
                .saturating_mul(2)
                .clamp(Duration::from_secs(5), Duration::from_secs(60));
        let mut eof_buf = [0u8; 16];
        let mut watch_eof = true;
        loop {
            tokio::select! {
                joined = join_set.join_next() => {
                    match joined {
                        Some(Ok((member, Some(delay)))) => {
                            results.insert(member, delay);
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(outer_deadline) => {
                    join_set.abort_all();
                    break;
                }
                r = stream.read(&mut eof_buf), if watch_eof => {
                    match r {
                        Ok(0) | Err(_) => {
                            // Client disconnected: cancel all remaining delay probes immediately.
                            join_set.abort_all();
                            return Ok(());
                        }
                        Ok(_) => {
                            // Unexpected trailing client bytes: stop reading to avoid spinning.
                            watch_eof = false;
                        }
                    }
                }
            }
        }
        if results.is_empty() {
            write_json(
                &mut stream,
                504,
                "Gateway Timeout",
                r#"{"message":"all group members timed out"}"#,
            )
            .await?;
        } else {
            let payload = serde_json::to_string(&results)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        return Ok(());
    }

    if method == "POST"
        && let Some(tag) = extract_endpoint_swap_tag(path)
    {
        let parsed = serde_json::from_slice::<EndpointSwapSpec>(body.as_slice());
        body.zeroize_all();
        match parsed {
            Ok(spec) => {
                if state.outbounds.get(&tag).is_none() {
                    drop(spec);
                    write_json(
                        &mut stream,
                        404,
                        "Not Found",
                        r#"{"message":"outbound not found"}"#,
                    )
                    .await?;
                    return Ok(());
                }
                let swap_res = state.outbounds.swap_endpoint(&tag, &spec);
                drop(spec);
                match swap_res {
                    Ok(res) => {
                        let payload = serde_json::to_string(&res)?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    Err(e) => {
                        let payload = serde_json::to_string(
                            &serde_json::json!({ "message": e.to_string() }),
                        )?;
                        write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    }
                }
            }
            Err(e) => {
                let payload =
                    serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                write_json(&mut stream, 400, "Bad Request", &payload).await?;
            }
        }
        return Ok(());
    }

    match (method, path) {
        ("GET", "/v1/autolist") => {
            let autolist = state.router.autolist();
            let snap = handle_get_autolist(&autolist);
            let payload = serde_json::to_string(&snap)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("POST", "/v1/autolist/add") => {
            let autolist = state.router.autolist();
            let res = handle_add_autolist(&autolist, &state.outbounds, body.as_slice());
            body.zeroize_all();
            match res {
                Ok(added) => {
                    let payload = serde_json::to_string(&added)?;
                    write_json(&mut stream, 200, "OK", &payload).await?;
                }
                Err(msg) => {
                    let payload = serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                }
            }
            return Ok(());
        }
        ("POST", "/v1/autolist/clear") => {
            let autolist = state.router.autolist();
            let resp = handle_clear_autolist(&autolist);
            let payload = serde_json::to_string(&resp)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("DELETE", p) if p.starts_with("/v1/autolist/") => {
            if let Some(target) = extract_autolist_target(p) {
                let autolist = state.router.autolist();
                match handle_delete_autolist(&autolist, &target) {
                    Ok((200, resp)) => {
                        let payload = serde_json::to_string(&resp)?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    Ok((_, resp)) => {
                        let payload = serde_json::to_string(&resp)?;
                        write_json(&mut stream, 404, "Not Found", &payload).await?;
                    }
                    Err(msg) => {
                        let payload =
                            serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                        write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    }
                }
                return Ok(());
            }
        }
        _ => {}
    }

    #[cfg(feature = "desync")]
    match (method, path) {
        ("GET", "/desync") => {
            if let Some(tag) = query
                .get("outbound")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                match state.outbounds.desync_status(tag) {
                    Some(snap) => {
                        let mut map = serde_json::Map::new();
                        map.insert(tag.to_string(), snap);
                        let payload =
                            serde_json::to_string(&serde_json::json!({ "outbounds": map }))?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    None => {
                        let payload = serde_json::to_string(&serde_json::json!({
                            "message": format!("desync outbound '{tag}' not found")
                        }))?;
                        write_json(&mut stream, 404, "Not Found", &payload).await?;
                    }
                }
            } else {
                let map = state.outbounds.desync_status_map();
                let payload = serde_json::to_string(&serde_json::json!({ "outbounds": map }))?;
                write_json(&mut stream, 200, "OK", &payload).await?;
            }
            return Ok(());
        }
        ("DELETE", "/desync") => {
            if let Some(tag) = query
                .get("outbound")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                if state.outbounds.desync_status(tag).is_none() {
                    let payload = serde_json::to_string(&serde_json::json!({
                        "message": format!("desync outbound '{tag}' not found")
                    }))?;
                    write_json(&mut stream, 404, "Not Found", &payload).await?;
                    return Ok(());
                }
                let outbounds = Arc::clone(&state.outbounds);
                let tag_owned = tag.to_string();
                let clear_res = tokio::task::spawn_blocking(move || {
                    outbounds.clear_desync_cache(Some(&tag_owned))
                })
                .await
                .map_err(|e| anyhow::anyhow!("clear desync cache task join error: {e}"))?;
                if let Err(e) = clear_res {
                    let payload =
                        serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    return Ok(());
                }
                let mut map = serde_json::Map::new();
                if let Some(snap) = state.outbounds.desync_status(tag) {
                    map.insert(tag.to_string(), snap);
                }
                let payload = serde_json::to_string(&serde_json::json!({ "outbounds": map }))?;
                write_json(&mut stream, 200, "OK", &payload).await?;
            } else {
                let outbounds = Arc::clone(&state.outbounds);
                let clear_res =
                    tokio::task::spawn_blocking(move || outbounds.clear_desync_cache(None))
                        .await
                        .map_err(|e| anyhow::anyhow!("clear desync cache task join error: {e}"))?;
                if let Err(e) = clear_res {
                    let payload =
                        serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    return Ok(());
                }
                let map = state.outbounds.desync_status_map();
                let payload = serde_json::to_string(&serde_json::json!({ "outbounds": map }))?;
                write_json(&mut stream, 200, "OK", &payload).await?;
            }
            return Ok(());
        }
        ("GET", "/v1/desync/status") => {
            let items = state.outbounds.desync_status_all();
            let payload = serde_json::to_string(&serde_json::json!({ "outbounds": items }))?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("GET", p) if p.starts_with("/v1/desync/") => {
            if let Some(tag) = extract_desync_tag(p) {
                match state.outbounds.desync_status(&tag) {
                    Some(snap) => {
                        let payload = serde_json::to_string(&snap)?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    None => {
                        let payload = serde_json::to_string(
                            &serde_json::json!({ "message": format!("desync outbound '{tag}' not found") }),
                        )?;
                        write_json(&mut stream, 404, "Not Found", &payload).await?;
                    }
                }
                return Ok(());
            }
        }
        ("DELETE", "/v1/desync/cache") => {
            let outbounds = Arc::clone(&state.outbounds);
            let clear_res = tokio::task::spawn_blocking(move || outbounds.clear_desync_cache(None))
                .await
                .map_err(|e| anyhow::anyhow!("clear desync cache task join error: {e}"))?;
            match clear_res {
                Ok(cleared) => {
                    let payload = serde_json::to_string(
                        &serde_json::json!({ "ok": true, "cleared": cleared }),
                    )?;
                    write_json(&mut stream, 200, "OK", &payload).await?;
                    return Ok(());
                }
                Err(e) => {
                    let payload =
                        serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    return Ok(());
                }
            }
        }
        ("DELETE", p) if p.starts_with("/v1/desync/") && p.ends_with("/cache") => {
            if let Some(tag) = extract_desync_cache_tag(p) {
                if state.outbounds.get(&tag).is_none() {
                    let payload = serde_json::to_string(
                        &serde_json::json!({ "message": format!("outbound '{tag}' not found") }),
                    )?;
                    write_json(&mut stream, 404, "Not Found", &payload).await?;
                    return Ok(());
                }
                let outbounds = Arc::clone(&state.outbounds);
                let tag_owned = tag.clone();
                let clear_res = tokio::task::spawn_blocking(move || {
                    outbounds.clear_desync_cache(Some(&tag_owned))
                })
                .await
                .map_err(|e| anyhow::anyhow!("clear desync cache task join error: {e}"))?;
                match clear_res {
                    Ok(cleared) => {
                        let payload = serde_json::to_string(
                            &serde_json::json!({ "ok": true, "tag": tag, "cleared": cleared }),
                        )?;
                        write_json(&mut stream, 200, "OK", &payload).await?;
                    }
                    Err(e) => {
                        let payload = serde_json::to_string(
                            &serde_json::json!({ "message": e.to_string() }),
                        )?;
                        write_json(&mut stream, 400, "Bad Request", &payload).await?;
                    }
                }
                return Ok(());
            }
        }
        _ => {}
    }

    #[cfg(feature = "scout")]
    match (method, path) {
        ("POST", "/v1/scout/start") => {
            let replace = query
                .get("replace")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let res = state
                .scout
                .start(body.as_slice(), replace, Arc::clone(&state.outbounds));
            body.zeroize_all();
            match res {
                Ok(started) => {
                    let payload = serde_json::to_string(&started)?;
                    write_json(&mut stream, 202, "Accepted", &payload).await?;
                }
                Err((404, msg)) => {
                    let payload = serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                    write_json(&mut stream, 404, "Not Found", &payload).await?;
                }
                Err((409, msg)) => {
                    let payload = serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                    write_json(&mut stream, 409, "Conflict", &payload).await?;
                }
                Err((_, msg)) => {
                    let payload = serde_json::to_string(&serde_json::json!({ "message": msg }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                }
            }
            return Ok(());
        }
        ("GET", "/v1/scout/status") => {
            let snap = state.scout.status();
            let payload = serde_json::to_string(&snap)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("POST", "/v1/scout/stop") => {
            let resp = state.scout.stop();
            let payload = serde_json::to_string(&resp)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
            return Ok(());
        }
        ("GET", "/v1/scout/stream") => {
            let since_id = last_event_id
                .or_else(|| query.get("since").and_then(|s| s.parse::<u64>().ok()))
                .unwrap_or(0);
            let follow = query
                .get("follow")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            drop(body);
            stream_http_scout_sse(stream, state, since_id, follow).await?;
            return Ok(());
        }
        _ => {}
    }
    #[cfg(not(feature = "scout"))]
    let _ = last_event_id;

    match (method, path) {
        ("GET", "/") => {
            write_json(&mut stream, 200, "OK", r#"{"hello":"awgm-core"}"#).await?;
        }
        ("GET", "/version") => {
            let payload = serde_json::to_string(&VersionResp {
                version: &state.version,
                meta: true,
                premium: true,
            })?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/configs") => {
            let payload = serde_json::json!({
                "port": 0,
                "socks-port": 0,
                "redir-port": 0,
                "tproxy-port": 0,
                "mixed-port": 0,
                "allow-lan": true,
                "bind-address": "*",
                "mode": "rule",
                "log-level": "info",
                "ipv6": true
            })
            .to_string();
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/proxies") => {
            let proxies = state.outbounds.snapshot_all();
            let payload = serde_json::to_string(&serde_json::json!({ "proxies": proxies }))?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let name = percent_decode_path(&p["/proxies/".len()..]);
            if let Some(snap) = state.outbounds.snapshot_one(&name) {
                let payload = serde_json::to_string(&snap)?;
                write_json(&mut stream, 200, "OK", &payload).await?;
            } else {
                write_json(
                    &mut stream,
                    404,
                    "Not Found",
                    r#"{"message":"Proxy not found"}"#,
                )
                .await?;
            }
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let name = percent_decode_path(&p["/proxies/".len()..]);
            match serde_json::from_slice::<SelectBody>(body.as_slice()) {
                Ok(sel) => {
                    let ob = Arc::clone(&state.outbounds);
                    let target = sel.name;
                    let select_res = tokio::task::spawn_blocking(move || ob.select(&name, &target))
                        .await
                        .unwrap_or_else(|e| Err(anyhow::anyhow!("select task failed: {e}")));
                    match select_res {
                        Ok(()) => write_empty(&mut stream, 204, "No Content").await?,
                        Err(e) => {
                            let payload = serde_json::to_string(
                                &serde_json::json!({ "message": e.to_string() }),
                            )?;
                            write_json(&mut stream, 400, "Bad Request", &payload).await?;
                        }
                    }
                }
                Err(e) => {
                    let payload =
                        serde_json::to_string(&serde_json::json!({ "message": e.to_string() }))?;
                    write_json(&mut stream, 400, "Bad Request", &payload).await?;
                }
            }
        }
        ("GET", "/connections") => {
            let snap = state.stats.snapshot();
            let payload = serde_json::to_string(&snap)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("DELETE", "/connections") => {
            state.stats.close_all();
            write_empty(&mut stream, 204, "No Content").await?;
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            let id = &p["/connections/".len()..];
            state.stats.close_one(id);
            write_empty(&mut stream, 204, "No Content").await?;
        }
        ("GET", "/rules") => {
            let rules = state.router.rules_info();
            let payload = serde_json::to_string(&serde_json::json!({ "rules": rules }))?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/memory") => {
            let mem = StatsRegistry::memory_info();
            let payload = serde_json::to_string(&mem)?;
            write_json(&mut stream, 200, "OK", &payload).await?;
        }
        ("GET", "/traffic") => {
            drop(body);
            stream_http_traffic(stream, state).await?;
        }
        ("GET", "/logs") => {
            let min_rank = log_level_rank(query.get("level").map(String::as_str).unwrap_or("info"));
            drop(body);
            stream_http_logs(stream, state, min_rank).await?;
        }
        _ => {
            write_json(&mut stream, 404, "Not Found", r#"{"message":"Not Found"}"#).await?;
        }
    }
    Ok(())
}

// ---- RFC 6455 WebSocket & Streaming Endpoints (/traffic, /memory, /logs, /connections) ----

enum WsClientEvent {
    Ping(Vec<u8>),
    Pong,
    Close,
    Ignore,
}

async fn ws_write_frame(wr: &mut OwnedWriteHalf, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= usize::from(u16::MAX) {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(&header).await?;
        if !payload.is_empty() {
            wr.write_all(payload).await?;
        }
        wr.flush().await
    })
    .await
    .context("Clash API WebSocket write timeout")??;
    Ok(())
}

/// Cancel-safe RFC 6455 client frame reader operating on an accumulated byte buffer.
async fn ws_read_client_event(
    rd: &mut OwnedReadHalf,
    rx_buf: &mut Vec<u8>,
) -> Result<WsClientEvent> {
    loop {
        if rx_buf.len() >= 2 {
            let b0 = rx_buf[0];
            let b1 = rx_buf[1];
            let fin = (b0 & 0x80) != 0;
            let rsv = b0 & 0x70;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            if rsv != 0 {
                bail!("RFC 6455 violation: non-zero RSV bits without negotiated extensions");
            }
            if !masked {
                bail!("RFC 6455 violation: unmasked client WebSocket frame");
            }
            if !matches!(opcode, 0x00 | 0x01 | 0x02 | 0x08 | 0x09 | 0x0A) {
                bail!("RFC 6455 violation: reserved WebSocket opcode {opcode:#x}");
            }
            let is_control = (opcode & 0x08) != 0;
            if is_control && !fin {
                bail!("RFC 6455 violation: fragmented WebSocket control frame");
            }
            let len7 = (b1 & 0x7F) as usize;
            if is_control && len7 >= 126 {
                bail!("RFC 6455 violation: control frame uses extended payload length");
            }
            let (payload_len, hdr_len) = if len7 < 126 {
                (len7, 2usize)
            } else if len7 == 126 {
                if rx_buf.len() < 4 {
                    // Need more header bytes
                    let n = rd.read_buf(rx_buf).await?;
                    if n == 0 {
                        return Ok(WsClientEvent::Close);
                    }
                    continue;
                }
                let plen = u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize;
                if plen < 126 {
                    bail!("RFC 6455 violation: non-minimal 16-bit WebSocket payload length");
                }
                (plen, 4usize)
            } else {
                if rx_buf.len() < 10 {
                    let n = rd.read_buf(rx_buf).await?;
                    if n == 0 {
                        return Ok(WsClientEvent::Close);
                    }
                    continue;
                }
                let raw64 = u64::from_be_bytes([
                    rx_buf[2], rx_buf[3], rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8],
                    rx_buf[9],
                ]);
                if raw64 <= u64::from(u16::MAX) {
                    bail!("RFC 6455 violation: non-minimal 64-bit WebSocket payload length");
                }
                let plen = usize::try_from(raw64)
                    .map_err(|_| anyhow::anyhow!("WebSocket frame length overflow"))?;
                (plen, 10usize)
            };

            if payload_len > MAX_WS_CLIENT_FRAME_BYTES {
                bail!("client WebSocket frame exceeds {MAX_WS_CLIENT_FRAME_BYTES} bytes");
            }

            let total_len = hdr_len + 4 + payload_len;
            if rx_buf.len() >= total_len {
                let ev = if opcode == 0x09 {
                    let mask = [
                        rx_buf[hdr_len],
                        rx_buf[hdr_len + 1],
                        rx_buf[hdr_len + 2],
                        rx_buf[hdr_len + 3],
                    ];
                    let mut payload = rx_buf[hdr_len + 4..total_len].to_vec();
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i & 3];
                    }
                    WsClientEvent::Ping(payload)
                } else {
                    match opcode {
                        0x08 => WsClientEvent::Close,
                        0x0A => WsClientEvent::Pong,
                        _ => WsClientEvent::Ignore,
                    }
                };
                rx_buf.drain(..total_len);
                if rx_buf.is_empty() && rx_buf.capacity() > 4096 {
                    rx_buf.shrink_to(4096);
                }
                return Ok(ev);
            }
        }
        let n = rd.read_buf(rx_buf).await?;
        if n == 0 {
            return Ok(WsClientEvent::Close);
        }
    }
}

async fn handle_ws_route(
    mut stream: TcpStream,
    ws_key: &str,
    mut rx_buf: Vec<u8>,
    path: &str,
    query: &HashMap<String, String>,
    state: Arc<ClashApiState>,
) -> Result<()> {
    if !matches!(path, "/traffic" | "/memory" | "/logs" | "/connections") {
        write_json(&mut stream, 404, "Not Found", r#"{"message":"Not Found"}"#).await?;
        return Ok(());
    }

    let accept = compute_ws_accept(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Access-Control-Allow-Origin: *\r\n\r\n"
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(handshake.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API WebSocket 101 handshake write timeout")??;

    let (mut rd, mut wr) = stream.into_split();

    match path {
        "/traffic" => {
            let (mut prev_up, mut prev_down) = state.stats.totals();
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let (cur_up, cur_down) = state.stats.totals();
                        let sample = TrafficSample {
                            up: cur_up.saturating_sub(prev_up),
                            down: cur_down.saturating_sub(prev_down),
                        };
                        prev_up = cur_up;
                        prev_down = cur_down;
                        let payload = serde_json::to_string(&sample)?;
                        if ws_write_frame(&mut wr, 0x01, payload.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    ev = ws_read_client_event(&mut rd, &mut rx_buf) => {
                        match ev {
                            Ok(WsClientEvent::Ping(p)) => {
                                if ws_write_frame(&mut wr, 0x0A, &p).await.is_err() {
                                    break;
                                }
                            }
                            Ok(WsClientEvent::Ignore | WsClientEvent::Pong) => {}
                            Ok(WsClientEvent::Close) | Err(_) => {
                                let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                                break;
                            }
                        }
                    }
                }
            }
        }
        "/memory" => {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let mem = StatsRegistry::memory_info();
                        let payload = serde_json::to_string(&mem)?;
                        if ws_write_frame(&mut wr, 0x01, payload.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    ev = ws_read_client_event(&mut rd, &mut rx_buf) => {
                        match ev {
                            Ok(WsClientEvent::Ping(p)) => {
                                if ws_write_frame(&mut wr, 0x0A, &p).await.is_err() {
                                    break;
                                }
                            }
                            Ok(WsClientEvent::Ignore | WsClientEvent::Pong) => {}
                            Ok(WsClientEvent::Close) | Err(_) => {
                                let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                                break;
                            }
                        }
                    }
                }
            }
        }
        "/connections" => {
            let interval_ms = query
                .get("interval")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1000)
                .clamp(100, 60_000);
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let snap = state.stats.snapshot();
                        let payload = serde_json::to_string(&snap)?;
                        if ws_write_frame(&mut wr, 0x01, payload.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    ev = ws_read_client_event(&mut rd, &mut rx_buf) => {
                        match ev {
                            Ok(WsClientEvent::Ping(p)) => {
                                if ws_write_frame(&mut wr, 0x0A, &p).await.is_err() {
                                    break;
                                }
                            }
                            Ok(WsClientEvent::Ignore | WsClientEvent::Pong) => {}
                            Ok(WsClientEvent::Close) | Err(_) => {
                                let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                                break;
                            }
                        }
                    }
                }
            }
        }
        "/logs" => {
            let min_rank = log_level_rank(query.get("level").map(String::as_str).unwrap_or("info"));
            let mut rx = state.logs.subscribe();
            let mut ping_ticker = tokio::time::interval(WS_LOGS_PING_INTERVAL);
            ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate t=0 tick so first heartbeat fires after WS_LOGS_PING_INTERVAL
            ping_ticker.tick().await;
            let mut awaiting_pong = false;
            loop {
                tokio::select! {
                    _ = ping_ticker.tick() => {
                        if awaiting_pong {
                            let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                            break;
                        }
                        if ws_write_frame(&mut wr, 0x09, b"hb").await.is_err() {
                            break;
                        }
                        awaiting_pong = true;
                    }
                    res = rx.recv() => {
                        match res {
                            Ok(entry) => {
                                if log_level_rank(&entry.level) >= min_rank {
                                    let payload = serde_json::to_string(&entry)?;
                                    if ws_write_frame(&mut wr, 0x01, payload.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    ev = ws_read_client_event(&mut rd, &mut rx_buf) => {
                        match ev {
                            Ok(WsClientEvent::Ping(p)) => {
                                if ws_write_frame(&mut wr, 0x0A, &p).await.is_err() {
                                    break;
                                }
                            }
                            Ok(WsClientEvent::Pong) => {
                                awaiting_pong = false;
                            }
                            Ok(WsClientEvent::Ignore) => {}
                            Ok(WsClientEvent::Close) | Err(_) => {
                                let _ = ws_write_frame(&mut wr, 0x08, &[]).await;
                                break;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    Ok(())
}

async fn write_http_stream_headers(wr: &mut OwnedWriteHalf) -> Result<()> {
    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: application/json; charset=utf-8\r\n\
                Access-Control-Allow-Origin: *\r\n\
                Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
                Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
                Transfer-Encoding: chunked\r\n\
                Connection: close\r\n\r\n";
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(head.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .context("Clash API HTTP stream header write timeout")??;
    Ok(())
}

async fn write_http_chunk_line(wr: &mut OwnedWriteHalf, json: &str) -> Result<()> {
    let chunk = format!("{:x}\r\n{}\n\r\n", json.len() + 1, json);
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(chunk.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .context("Clash API HTTP stream chunk write timeout")??;
    Ok(())
}

async fn stream_http_traffic(stream: TcpStream, state: Arc<ClashApiState>) -> Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    write_http_stream_headers(&mut wr).await?;
    let (mut prev_up, mut prev_down) = state.stats.totals();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut drain = [0u8; 64];
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let (cur_up, cur_down) = state.stats.totals();
                let sample = TrafficSample {
                    up: cur_up.saturating_sub(prev_up),
                    down: cur_down.saturating_sub(prev_down),
                };
                prev_up = cur_up;
                prev_down = cur_down;
                let payload = serde_json::to_string(&sample)?;
                if write_http_chunk_line(&mut wr, &payload).await.is_err() {
                    break;
                }
            }
            res = rd.read(&mut drain) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(())
}

async fn stream_http_logs(
    stream: TcpStream,
    state: Arc<ClashApiState>,
    min_rank: u8,
) -> Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    write_http_stream_headers(&mut wr).await?;
    let mut rx = state.logs.subscribe();
    let mut drain = [0u8; 64];
    loop {
        tokio::select! {
            res = rx.recv() => {
                match res {
                    Ok(entry) => {
                        if log_level_rank(&entry.level) >= min_rank {
                            let payload = serde_json::to_string(&entry)?;
                            if write_http_chunk_line(&mut wr, &payload).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            res = rd.read(&mut drain) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "scout")]
async fn write_http_sse_headers(wr: &mut OwnedWriteHalf) -> Result<()> {
    let head = "HTTP/1.1 200 OK\r\n\
                Content-Type: text/event-stream; charset=utf-8\r\n\
                Cache-Control: no-cache\r\n\
                X-Accel-Buffering: no\r\n\
                Access-Control-Allow-Origin: *\r\n\
                Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
                Access-Control-Allow-Headers: Content-Type, Authorization, X-Awgm-Token, Last-Event-ID\r\n\
                Transfer-Encoding: chunked\r\n\
                Connection: close\r\n\r\n";
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(head.as_bytes()).await?;
        wr.flush().await
    })
    .await
    .context("Clash API SSE header write timeout")??;
    Ok(())
}

#[cfg(feature = "scout")]
async fn write_http_chunk_raw(wr: &mut OwnedWriteHalf, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let prefix = format!("{:x}\r\n", data.len());
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(prefix.as_bytes()).await?;
        wr.write_all(data).await?;
        wr.write_all(b"\r\n").await?;
        wr.flush().await
    })
    .await
    .context("Clash API SSE chunk write timeout")??;
    Ok(())
}

#[cfg(feature = "scout")]
async fn write_http_chunk_end(wr: &mut OwnedWriteHalf) -> Result<()> {
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        wr.write_all(b"0\r\n\r\n").await?;
        wr.flush().await
    })
    .await
    .context("Clash API SSE EOF write timeout")??;
    Ok(())
}

#[cfg(feature = "scout")]
fn format_sse_frame(id: u64, event_type: &str, data: &str) -> String {
    let clean_type: String = event_type
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    let ev_name = if clean_type.is_empty() {
        "message"
    } else {
        clean_type.as_str()
    };
    let mut out = format!("id: {id}\nevent: {ev_name}\n");
    if data.is_empty() {
        out.push_str("data: \n");
    } else {
        for line in data.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            for part in line.split('\r') {
                out.push_str("data: ");
                out.push_str(part);
                out.push('\n');
            }
        }
    }
    out.push('\n');
    out
}

#[cfg(feature = "scout")]
async fn stream_http_scout_sse(
    stream: TcpStream,
    state: Arc<ClashApiState>,
    since_id: u64,
    follow: bool,
) -> Result<()> {
    let (mut rd, mut wr) = stream.into_split();
    write_http_sse_headers(&mut wr).await?;

    let sub = state.scout.subscribe(since_id);
    let target_scan_id = sub.scan_id;
    let mut rx = sub.rx;
    let mut last_sent_id = sub.effective_since_id;
    let mut saw_terminal = false;
    for ev in sub.backlog {
        if !follow && ev.scan_id != target_scan_id {
            continue;
        }
        let frame = format_sse_frame(ev.id, &ev.event_type, &ev.data);
        if write_http_chunk_raw(&mut wr, frame.as_bytes())
            .await
            .is_err()
        {
            return Ok(());
        }
        last_sent_id = ev.id;
        if ev.event_type == "done" || ev.event_type == "error" {
            saw_terminal = true;
        }
    }

    if !follow && (!sub.active || saw_terminal) {
        let _ = write_http_chunk_end(&mut wr).await;
        return Ok(());
    }

    let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    keepalive.tick().await;
    let mut drain = [0u8; 64];

    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                if write_http_chunk_raw(&mut wr, b": keepalive\n\n").await.is_err() {
                    break;
                }
            }
            res = rx.recv() => {
                match res {
                    Ok(ev) => {
                        if !follow && ev.scan_id != target_scan_id {
                            let _ = write_http_chunk_end(&mut wr).await;
                            break;
                        }
                        if ev.id <= last_sent_id {
                            if !follow && (ev.event_type == "done" || ev.event_type == "error") {
                                let _ = write_http_chunk_end(&mut wr).await;
                                break;
                            }
                            continue;
                        }
                        last_sent_id = ev.id;
                        let frame = format_sse_frame(ev.id, &ev.event_type, &ev.data);
                        if write_http_chunk_raw(&mut wr, frame.as_bytes()).await.is_err() {
                            break;
                        }
                        if !follow && (ev.event_type == "done" || ev.event_type == "error") {
                            let _ = write_http_chunk_end(&mut wr).await;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let (missed, still_active, cur_scan_id) = state
                            .scout
                            .replay_since(last_sent_id, (!follow).then_some(target_scan_id));
                        let mut write_failed = false;
                        for ev in missed {
                            if ev.id <= last_sent_id {
                                continue;
                            }
                            last_sent_id = ev.id;
                            let frame = format_sse_frame(ev.id, &ev.event_type, &ev.data);
                            if write_http_chunk_raw(&mut wr, frame.as_bytes()).await.is_err() {
                                write_failed = true;
                                break;
                            }
                            if ev.event_type == "done" || ev.event_type == "error" {
                                saw_terminal = true;
                            }
                        }
                        if write_failed {
                            break;
                        }
                        if !follow && (saw_terminal || !still_active || cur_scan_id != target_scan_id) {
                            let _ = write_http_chunk_end(&mut wr).await;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        let _ = write_http_chunk_end(&mut wr).await;
                        break;
                    }
                }
            }
            res = rd.read(&mut drain) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    Ok(())
}

async fn write_json(stream: &mut TcpStream, code: u16, reason: &str, body: &str) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-Awgm-Token, Last-Event-ID\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API JSON write timeout")??;
    Ok(())
}

async fn write_empty(stream: &mut TcpStream, code: u16, reason: &str) -> Result<()> {
    // RFC 9110 §8.6: MUST NOT send `Content-Length` on 1xx or 204 No Content responses.
    let cl_header = if code == 204 || (100..200).contains(&code) {
        ""
    } else {
        "Content-Length: 0\r\n"
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-Awgm-Token, Last-Event-ID\r\n\
         {cl_header}\
         Connection: close\r\n\r\n"
    );
    tokio::time::timeout(API_WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .context("Clash API empty response write timeout")??;
    Ok(())
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if let Some(mut prev) = map.insert(percent_decode_query(k), percent_decode_query(v)) {
            prev.zeroize();
        }
    }
    map
}

fn percent_decode_path(input: &str) -> String {
    percent_decode_inner(input, false)
}

fn percent_decode_query(input: &str) -> String {
    percent_decode_inner(input, true)
}

fn percent_decode_inner(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(err) => {
            let mut raw = err.into_bytes();
            let lossy = String::from_utf8_lossy(&raw).into_owned();
            raw.zeroize();
            lossy
        }
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::Config;

    #[test]
    fn proxies_delay_edge_case_never_panics() {
        assert_eq!(extract_proxy_delay_name("/proxies/delay"), None);
        assert_eq!(extract_proxy_delay_name("/proxies//delay"), None);
        assert_eq!(
            extract_proxy_delay_name("/proxies/VLESS+REALITY/delay").as_deref(),
            Some("VLESS+REALITY")
        );
        assert_eq!(extract_group_delay_name("/group/delay"), None);
        assert_eq!(extract_group_delay_name("/group//delay"), None);
        assert_eq!(
            extract_group_delay_name("/group/Auto%20Select/delay").as_deref(),
            Some("Auto Select")
        );
    }

    #[test]
    fn path_decode_preserves_plus_and_query_decodes_plus() {
        assert_eq!(percent_decode_path("VLESS+REALITY%201"), "VLESS+REALITY 1");
        assert_eq!(percent_decode_query("a+b%20c"), "a b c");
    }

    #[test]
    fn bearer_and_query_token_secret_check_works() {
        assert!(verify_bearer_secret(Some("Bearer topsecret"), "topsecret"));
        assert!(!verify_bearer_secret(Some("Bearer wrong"), "topsecret"));
        assert!(!verify_bearer_secret(None, "topsecret"));
        assert!(verify_api_secret(
            None,
            None,
            Some("topsecret"),
            "topsecret"
        ));
        assert!(verify_api_secret(
            None,
            Some("topsecret"),
            None,
            "topsecret"
        ));
        assert!(!verify_api_secret(
            None,
            Some("wrong"),
            Some("wrong"),
            "topsecret"
        ));
        assert_eq!(
            extract_endpoint_swap_tag("/v1/endpoints/warp%20h3/swap").as_deref(),
            Some("warp h3")
        );
        assert_eq!(extract_endpoint_swap_tag("/v1/endpoints//swap"), None);
        assert_eq!(extract_endpoint_swap_tag("/v1/endpoints/a/b/swap"), None);
    }

    #[test]
    fn rfc6455_websocket_accept_vector() {
        // Official RFC 6455 §1.3 test vector
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    async fn read_ws_text_frame(stream: &mut TcpStream) -> String {
        let mut h = [0u8; 2];
        stream.read_exact(&mut h).await.unwrap();
        assert_eq!(h[0], 0x81, "expected FIN Text frame");
        assert_eq!(h[1] & 0x80, 0, "server WS frames must not be masked");
        let len7 = (h[1] & 0x7F) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b).await.unwrap();
            u16::from_be_bytes(b) as usize
        } else {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b).await.unwrap();
            u64::from_be_bytes(b) as usize
        };
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        String::from_utf8(payload).unwrap()
    }

    #[tokio::test]
    async fn clash_websocket_streaming_endpoints_and_token_auth() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            Some("s3cr3t".to_string()),
            outbounds,
            router,
            Arc::clone(&stats),
            logs.clone(),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (s, _) = listener.accept().await.unwrap();
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        // 1. Unauthorized WebSocket attempt without ?token= gets 401
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /traffic HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = vec![0u8; 512];
            let n = cli.read(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 401"));
        }

        // 2. Authorized WS /traffic receives JSON {"up":0,"down":0} and answers masked Ping -> Pong
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /traffic?token=s3cr3t HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let head_str = String::from_utf8_lossy(&head);
            assert!(head_str.starts_with("HTTP/1.1 101"));
            assert!(head_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

            let first = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&first).unwrap();
            assert_eq!(v["up"], 0);
            assert_eq!(v["down"], 0);

            // Send masked Ping("hi") and verify server Pong("hi")
            let mask = [0x12u8, 0x34, 0x56, 0x78];
            let ping_frame = [
                0x89u8,
                0x82,
                mask[0],
                mask[1],
                mask[2],
                mask[3],
                b'h' ^ mask[0],
                b'i' ^ mask[1],
            ];
            cli.write_all(&ping_frame).await.unwrap();
            let mut pong_hdr = [0u8; 2];
            cli.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr, [0x8A, 2]);
            let mut pong_body = [0u8; 2];
            cli.read_exact(&mut pong_body).await.unwrap();
            assert_eq!(&pong_body, b"hi");
        }

        // 3. Authorized WS /connections?interval=100 streams ConnectionsReport
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /connections?token=s3cr3t&interval=100 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
            let frame = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert!(v.get("downloadTotal").is_some());
            assert!(v.get("uploadTotal").is_some());
            assert!(v.get("connections").unwrap().is_array());
        }

        // 4. Authorized WS /logs?level=warning filters out info and streams warning
        {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /logs?token=s3cr3t&level=warning HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
            // Wait briefly for server task to subscribe before publishing
            tokio::time::sleep(Duration::from_millis(20)).await;
            logs.publish("info", "filtered out".to_string());
            logs.publish("warning", "visible warn".to_string());
            let frame = read_ws_text_frame(&mut cli).await;
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            assert_eq!(v["type"], "warning");
            assert_eq!(v["payload"], "visible warn");
        }

        srv_task.await.unwrap();
    }

    async fn http_roundtrip(addr: SocketAddr, raw_req: &str) -> String {
        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn endpoint_swap_and_scout_sse_control_api_e2e() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "endpoints": [
                    {"type": "masque", "tag": "warp-m", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2", "transport": "h3"}
                ],
                "outbounds": [
                    {"type": "direct", "tag": "direct"}
                ]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            Some("tok123".to_string()),
            Arc::clone(&outbounds),
            router,
            stats,
            logs,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        // 1. Live swap on MASQUE endpoint via X-Awgm-Token
        let swap_body = r#"{"endpoint":"162.159.198.2:8443","sni":"yandex.ru","transport":"h2"}"#;
        let resp = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "unexpected resp: {resp}");
        assert!(resp.contains("\"kind\":\"MASQUE-H2\""));
        assert!(resp.contains("\"endpoint\":\"162.159.198.2:8443\""));
        assert_eq!(outbounds.get("warp-m").unwrap().kind(), "MASQUE-H2");

        // 2. Swap on non-existent endpoint returns 404; on `direct` returns 400
        let resp_404 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/missing/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp_404.starts_with("HTTP/1.1 404"));
        let resp_400 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/direct/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{swap_body}",
                swap_body.len()
            ),
        )
        .await;
        assert!(resp_400.starts_with("HTTP/1.1 400"));

        // 3. Scout API start -> SSE stream -> status (with empty MASQUE candidates for fast deterministic finish)
        #[cfg(feature = "scout")]
        {
            let start_body =
                r#"{"mode":"masque","auto_swap_tag":"warp-m","masque":{"candidates":[]}}"#;
            let resp_start = http_roundtrip(
                addr,
                &format!(
                    "POST /v1/scout/start HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok123\r\nContent-Length: {}\r\n\r\n{start_body}",
                    start_body.len()
                ),
            )
            .await;
            assert!(
                resp_start.starts_with("HTTP/1.1 202"),
                "unexpected start resp: {resp_start}"
            );

            let resp_sse = http_roundtrip(
                addr,
                "GET /v1/scout/stream?token=tok123 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(
                resp_sse.contains("Content-Type: text/event-stream"),
                "unexpected SSE resp: {resp_sse}"
            );
            assert!(
                resp_sse.contains("event: start"),
                "missing start event: {resp_sse}"
            );
            assert!(
                resp_sse.contains("event: done"),
                "missing done event: {resp_sse}"
            );

            let resp_status = http_roundtrip(
                addr,
                "GET /v1/scout/status HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\n\r\n",
            )
            .await;
            assert!(resp_status.starts_with("HTTP/1.1 200"));
            assert!(resp_status.contains("\"finished\":true"));
            assert!(resp_status.contains("\"exit_code\":0"));

            // Running scan returns 409 on overlapping start and stops cleanly via /v1/scout/stop
            let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let silent_port = silent.local_addr().unwrap().port();
            let slow_body = format!(
                r#"{{"mode":"masque","timeout_ms":5000,"masque":{{"candidates":[{{"transport":"h3","endpoint":"127.0.0.1","port":{silent_port}}}]}}}}"#
            );
            let r1 = http_roundtrip(
                addr,
                &format!(
                    "POST /v1/scout/start HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{slow_body}",
                    slow_body.len()
                ),
            )
            .await;
            assert!(r1.starts_with("HTTP/1.1 202"));
            let r_conflict = http_roundtrip(
                addr,
                &format!(
                    "POST /v1/scout/start HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{slow_body}",
                    slow_body.len()
                ),
            )
            .await;
            assert!(r_conflict.starts_with("HTTP/1.1 409"));
            let r_stop = http_roundtrip(
                addr,
                "POST /v1/scout/stop HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\n\r\n",
            )
            .await;
            assert!(r_stop.starts_with("HTTP/1.1 200"));
            assert!(r_stop.contains("\"stopped\":true"));

            // Replace=1 terminates Scan A's active follow=0 SSE stream cleanly without splicing Scan B
            let r_a = http_roundtrip(
                addr,
                &format!(
                    "POST /v1/scout/start?replace=1 HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{slow_body}",
                    slow_body.len()
                ),
            )
            .await;
            assert!(r_a.starts_with("HTTP/1.1 202"));
            let sse_a_task = tokio::spawn(async move {
                http_roundtrip(
                    addr,
                    "GET /v1/scout/stream?token=tok123 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .await
            });
            tokio::time::sleep(Duration::from_millis(40)).await;
            let r_b = http_roundtrip(
                addr,
                &format!(
                    "POST /v1/scout/start?replace=1 HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: {}\r\n\r\n{start_body}",
                    start_body.len()
                ),
            )
            .await;
            assert!(r_b.starts_with("HTTP/1.1 202"));
            let sse_a = tokio::time::timeout(Duration::from_secs(3), sse_a_task)
                .await
                .expect("replaced scan SSE stream should terminate cleanly")
                .unwrap();
            assert!(
                sse_a.contains("event: done"),
                "Scan A SSE must terminate with done: {sse_a}"
            );
            assert!(
                sse_a.contains("\"replaced\":true"),
                "Scan A SSE must reflect replaced synthetic done: {sse_a}"
            );
            // Replay with Last-Event-ID >= latest event closes immediately when scan is finished
            tokio::time::sleep(Duration::from_millis(40)).await;
            let sse_dedup = tokio::time::timeout(
                Duration::from_secs(2),
                http_roundtrip(
                    addr,
                    "GET /v1/scout/stream HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nLast-Event-ID: 999999\r\n\r\n",
                ),
            )
            .await
            .expect("Last-Event-ID past terminal event must close immediately");
            assert!(sse_dedup.contains("Content-Type: text/event-stream"));
            assert!(!sse_dedup.contains("event: "));
            drop(silent);
        }

        // 4. HTTP framing hardening: chunked Transfer-Encoding, malformed/overflow Content-Length, TE+CL conflict
        let chunk_payload = r#"{"endpoint":"162.159.198.4:443","sni":"vk.com","transport":"h3"}"#;
        let chunked_req = format!(
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload
        );
        let resp_chunked = http_roundtrip(addr, &chunked_req).await;
        assert!(
            resp_chunked.starts_with("HTTP/1.1 200"),
            "chunked swap failed: {resp_chunked}"
        );
        assert!(resp_chunked.contains("\"endpoint\":\"162.159.198.4:443\""));

        let resp_bad_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: nope\r\n\r\n{}",
        )
        .await;
        assert!(resp_bad_cl.starts_with("HTTP/1.1 400"));

        let resp_big_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nContent-Length: 99999999999999\r\n\r\n",
        )
        .await;
        assert!(resp_big_cl.starts_with("HTTP/1.1 413"));

        let resp_te_cl = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(resp_te_cl.starts_with("HTTP/1.1 400"));

        let resp_te_gzip = http_roundtrip(
            addr,
            "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: gzip\r\n\r\n",
        )
        .await;
        assert!(resp_te_gzip.starts_with("HTTP/1.1 501"));

        // Oversized chunk-size extension line must be rejected with 413
        let huge_ext = "a".repeat(MAX_CHUNK_LINE_BYTES + 64);
        let resp_huge_chunk_line = http_roundtrip(
            addr,
            &format!(
                "POST /v1/endpoints/warp-m/swap HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: tok123\r\nTransfer-Encoding: chunked\r\n\r\n1;{huge_ext}\r\nx\r\n0\r\n\r\n"
            ),
        )
        .await;
        assert!(resp_huge_chunk_line.starts_with("HTTP/1.1 413"));

        #[cfg(feature = "scout")]
        {
            let frame = format_sse_frame(7, "hit\nevent: forged", "line1\r\nline2\nline3\rline4");
            assert_eq!(
                frame,
                "id: 7\nevent: hitevent: forged\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n"
            );
        }

        // Verify EndpointSwapSpec redacts preshared_key in Debug formatting
        let redacted = EndpointSwapSpec {
            endpoint: "1.2.3.4:51820".into(),
            preshared_key: Some("TOP_SECRET_PSK".into()),
            ..Default::default()
        };
        let dbg = format!("{redacted:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("TOP_SECRET_PSK"));

        srv_task.abort();
    }

    #[test]
    fn zeroizing_buf_grows_and_consumes_prefix_preserving_bytes() {
        let mut z = ZeroizingBuf::with_capacity(8);
        z.push_slice(b"hello ");
        z.push_slice(b"secret-world-1234567890");
        assert_eq!(z.as_slice(), b"hello secret-world-1234567890");
        z.consume_prefix(6);
        assert_eq!(z.as_slice(), b"secret-world-1234567890");
        z.consume_prefix(100);
        assert!(z.as_slice().is_empty());
    }

    #[tokio::test]
    async fn autolist_v1_endpoints_auth_crud_and_live_routing_e2e() {
        use awgm_proto::{Network, TargetAddr};
        use awgm_router::{DpiFailureKind, MatchContext};

        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]}
                ],
                "route": {
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(64);
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            Some("autolist-tok".to_string()),
            outbounds,
            Arc::clone(&router),
            stats,
            logs,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        let split_body = |resp: &str| -> serde_json::Value {
            let body = resp.split_once("\r\n\r\n").unwrap().1;
            serde_json::from_str(body).unwrap()
        };

        // 1. Unauthorized GET /v1/autolist -> 401
        let unauth =
            http_roundtrip(addr, "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        // 2. Authorized via ?token= -> empty snapshot with status & stats
        let initial = http_roundtrip(
            addr,
            "GET /v1/autolist?token=autolist-tok HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(initial.starts_with("HTTP/1.1 200"));
        let v_init = split_body(&initial);
        assert_eq!(v_init["status"]["enabled"], true);
        assert_eq!(v_init["status"]["target_outbound"], "vpn-main");
        assert_eq!(v_init["stats"]["active_domains"], 0);
        assert_eq!(v_init["domains"].as_array().unwrap().len(), 0);

        // 3. POST /v1/autolist/add via Authorization: Bearer with optional ttl_secs
        let add_body = r#"{"domain":"Video.Example.COM.","ttl_secs":3600}"#;
        let add_resp = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer autolist-tok\r\nContent-Length: {}\r\n\r\n{add_body}",
                add_body.len()
            ),
        )
        .await;
        assert!(
            add_resp.starts_with("HTTP/1.1 200"),
            "unexpected add resp: {add_resp}"
        );
        let v_add = split_body(&add_resp);
        assert_eq!(v_add["added"], true);
        assert_eq!(v_add["entry"]["domain"], "video.example.com");
        assert_eq!(v_add["entry"]["reason"], "manual");
        assert_eq!(v_add["entry"]["outbound"], "vpn-main");
        assert!(v_add["entry"]["ttl_remaining_secs"].as_u64().unwrap() > 3500);

        // Immediately takes effect in Router::route without restart!
        let dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("cdn.video.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(dec.outbound, "vpn-main");
        assert_eq!(dec.rule_name, "Autolist");
        assert_eq!(dec.rule_payload, "video.example.com");

        // Record a DPI failure suspect to verify GET /v1/autolist surfaces suspects & counters
        router.autolist().record_failure(
            Some("dpi-test.org"),
            Some("93.184.216.34".parse().unwrap()),
            DpiFailureKind::TcpRstAfterClientHello,
        );

        let after_add = http_roundtrip(
            addr,
            "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(after_add.starts_with("HTTP/1.1 200"));
        let v_after = split_body(&after_add);
        assert_eq!(v_after["stats"]["active_domains"], 1);
        assert_eq!(v_after["stats"]["tracked_suspects"], 1);
        assert_eq!(v_after["stats"]["total_tcp_rst"], 1);
        assert_eq!(v_after["stats"]["total_route_hits"], 1);
        assert_eq!(v_after["domains"][0]["domain"], "video.example.com");
        assert_eq!(v_after["suspects"][0]["target"], "dpi-test.org");

        // 4. Invalid domain and unknown outbound rejected with 400
        let bad_dom = r#"{"domain":"not_valid host"}"#;
        let resp_bad = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_dom}",
                bad_dom.len()
            ),
        )
        .await;
        assert!(resp_bad.starts_with("HTTP/1.1 400"));

        let bad_ob = r#"{"domain":"good.example.com","outbound":"nonexistent"}"#;
        let resp_bad_ob = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_ob}",
                bad_ob.len()
            ),
        )
        .await;
        assert!(resp_bad_ob.starts_with("HTTP/1.1 400"));

        // 5. DELETE /v1/autolist/{domain} removes entry and immediately stops routing via autolist
        let del_resp = http_roundtrip(
            addr,
            "DELETE /v1/autolist/Video.Example.COM. HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_resp.starts_with("HTTP/1.1 200"), "del resp: {del_resp}");
        let v_del = split_body(&del_resp);
        assert_eq!(v_del["removed"], true);
        assert_eq!(v_del["domain"], "video.example.com");

        let dec_after_del = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("cdn.video.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(dec_after_del.outbound, "direct");

        // Deleting again returns 404; invalid domain path returns 400; empty path returns 404
        let del_missing = http_roundtrip(
            addr,
            "DELETE /v1/autolist/video.example.com HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_missing.starts_with("HTTP/1.1 404"));

        let del_invalid = http_roundtrip(
            addr,
            "DELETE /v1/autolist/notadomain HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_invalid.starts_with("HTTP/1.1 400"));

        let del_double_dot = http_roundtrip(
            addr,
            "DELETE /v1/autolist/example.com.. HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_double_dot.starts_with("HTTP/1.1 400"));

        let del_empty = http_roundtrip(
            addr,
            "DELETE /v1/autolist/ HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_empty.starts_with("HTTP/1.1 404"));

        let del_multi = http_roundtrip(
            addr,
            "DELETE /v1/autolist/a/b HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_multi.starts_with("HTTP/1.1 404"));

        // 5b. Add & delete IPv6 via API (including bracketed percent-encoded IPv6 path)
        let add_v6 = r#"{"ip":"2606:4700::1111","ttl":600}"#;
        let resp_add_v6 = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{add_v6}",
                add_v6.len()
            ),
        )
        .await;
        assert!(
            resp_add_v6.starts_with("HTTP/1.1 200"),
            "add v6 resp: {resp_add_v6}"
        );
        let v_add_v6 = split_body(&resp_add_v6);
        assert_eq!(v_add_v6["ip_entry"]["ip"], "2606:4700::1111");

        let del_v6 = http_roundtrip(
            addr,
            "DELETE /v1/autolist/%5B2606%3A4700%3A%3A1111%5D HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_v6.starts_with("HTTP/1.1 200"), "del v6 resp: {del_v6}");
        let v_del_v6 = split_body(&del_v6);
        assert_eq!(v_del_v6["removed"], true);
        assert_eq!(v_del_v6["ip"], "2606:4700::1111");

        // Bracketed IPv4 is not valid URI IPv6 syntax -> 400
        let del_bracket_v4 = http_roundtrip(
            addr,
            "DELETE /v1/autolist/%5B93.184.216.34%5D HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        assert!(del_bracket_v4.starts_with("HTTP/1.1 400"));

        // Bogon IP add rejected with 400
        let bad_ip = r#"{"ip":"127.0.0.1"}"#;
        let resp_bad_ip = http_roundtrip(
            addr,
            &format!(
                "POST /v1/autolist/add HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\nContent-Length: {}\r\n\r\n{bad_ip}",
                bad_ip.len()
            ),
        )
        .await;
        assert!(resp_bad_ip.starts_with("HTTP/1.1 400"));

        // 6. POST /v1/autolist/clear wipes domains, IPs, suspects, and cooldowns
        router
            .autolist()
            .add_domain("one.example.org", None, None)
            .unwrap();
        router
            .autolist()
            .add_ip("93.184.216.34".parse().unwrap(), Some(120), None)
            .unwrap();
        let clear_resp = http_roundtrip(
            addr,
            "POST /v1/autolist/clear HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer autolist-tok\r\n\r\n",
        )
        .await;
        assert!(
            clear_resp.starts_with("HTTP/1.1 200"),
            "clear resp: {clear_resp}"
        );
        let v_clear = split_body(&clear_resp);
        assert_eq!(v_clear["cleared"], true);
        assert_eq!(v_clear["cleared_domains"], 1);
        assert_eq!(v_clear["cleared_ips"], 1);
        assert_eq!(v_clear["cleared_suspects"], 1);
        assert_eq!(v_clear["cleared_cooldowns"], 2);

        let final_snap = http_roundtrip(
            addr,
            "GET /v1/autolist HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: autolist-tok\r\n\r\n",
        )
        .await;
        let v_final = split_body(&final_snap);
        assert_eq!(v_final["stats"]["active_domains"], 0);
        assert_eq!(v_final["stats"]["active_ips"], 0);
        assert_eq!(v_final["stats"]["tracked_suspects"], 0);
        assert_eq!(v_final["stats"]["active_cooldowns"], 0);

        srv_task.abort();
    }

    #[cfg(feature = "desync")]
    #[tokio::test]
    async fn desync_api_status_and_cache_clear() {
        let cfg: awgm_proto::Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    { "type": "direct", "tag": "direct" },
                    { "type": "desync", "tag": "dpi-auto", "preset": "auto", "desync_fallback": "direct" }
                ]
            }"#,
        )
        .unwrap();
        cfg.validate().unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let stats = StatsRegistry::new();
        let logs = LogBroadcaster::new(16);
        let state = Arc::new(ClashApiState::new(
            "0.1.0".to_string(),
            Some("desync-tok".to_string()),
            outbounds,
            router,
            stats,
            logs,
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(stream, st).await;
                });
            }
        });

        let unauth = http_roundtrip(
            addr,
            "GET /v1/desync/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        let list = http_roundtrip(
            addr,
            "GET /v1/desync/status HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(list.starts_with("HTTP/1.1 200"), "list resp: {list}");
        let body_idx = list.find("\r\n\r\n").unwrap() + 4;
        let v: serde_json::Value = serde_json::from_str(&list[body_idx..]).unwrap();
        assert_eq!(v["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(v["outbounds"][0]["tag"], "dpi-auto");
        assert_eq!(v["outbounds"][0]["adaptive"], true);

        let one = http_roundtrip(
            addr,
            "GET /v1/desync/dpi-auto HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(one.starts_with("HTTP/1.1 200"));

        let missing = http_roundtrip(
            addr,
            "GET /v1/desync/nonexistent HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"));

        let clear_one = http_roundtrip(
            addr,
            "DELETE /v1/desync/dpi-auto/cache HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(clear_one.starts_with("HTTP/1.1 200"));

        let clear_direct = http_roundtrip(
            addr,
            "DELETE /v1/desync/direct/cache HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(clear_direct.starts_with("HTTP/1.1 400"));

        let clear_all = http_roundtrip(
            addr,
            "DELETE /v1/desync/cache HTTP/1.1\r\nHost: localhost\r\nX-Awgm-Token: desync-tok\r\n\r\n",
        )
        .await;
        assert!(clear_all.starts_with("HTTP/1.1 200"));

        // Clash-compatible GET/DELETE /desync?outbound=<tag> used by awg-manager Sing-box UI
        let clash_get = http_roundtrip(
            addr,
            "GET /desync?outbound=dpi-auto HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(
            clash_get.starts_with("HTTP/1.1 200"),
            "clash_get: {clash_get}"
        );
        let body_idx = clash_get.find("\r\n\r\n").unwrap() + 4;
        let cv: serde_json::Value = serde_json::from_str(&clash_get[body_idx..]).unwrap();
        assert_eq!(cv["outbounds"]["dpi-auto"]["partition"], "dpi-auto");
        assert!(cv["outbounds"]["dpi-auto"]["entries"].is_object());

        let clash_missing = http_roundtrip(
            addr,
            "GET /desync?outbound=nonexistent HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(clash_missing.starts_with("HTTP/1.1 404"));

        let clash_del = http_roundtrip(
            addr,
            "DELETE /desync?outbound=dpi-auto HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(
            clash_del.starts_with("HTTP/1.1 200"),
            "clash_del: {clash_del}"
        );
        let del_idx = clash_del.find("\r\n\r\n").unwrap() + 4;
        let dv: serde_json::Value = serde_json::from_str(&clash_del[del_idx..]).unwrap();
        assert_eq!(dv["outbounds"]["dpi-auto"]["entry_count"], 0);

        let clash_del_direct = http_roundtrip(
            addr,
            "DELETE /desync?outbound=direct HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(clash_del_direct.starts_with("HTTP/1.1 404"));

        let clash_get_all = http_roundtrip(
            addr,
            "GET /desync HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(clash_get_all.starts_with("HTTP/1.1 200"));
        let all_idx = clash_get_all.find("\r\n\r\n").unwrap() + 4;
        let av: serde_json::Value = serde_json::from_str(&clash_get_all[all_idx..]).unwrap();
        assert!(av["outbounds"]["dpi-auto"].is_object());
        assert!(av["outbounds"]["direct"].is_null());

        let clash_del_all = http_roundtrip(
            addr,
            "DELETE /desync HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer desync-tok\r\n\r\n",
        )
        .await;
        assert!(clash_del_all.starts_with("HTTP/1.1 200"));

        srv_task.abort();
    }

    async fn http_roundtrip_bytes(addr: SocketAddr, raw_req: &[u8]) -> String {
        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(raw_req).await.unwrap();
        let mut resp = Vec::new();
        cli.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn delay_endpoints_reject_ssrf_and_unknown_proxy() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "selector", "tag": "sel", "outbounds": ["direct"], "default": "direct"}
                ]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            None,
            outbounds,
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        for bad_url in [
            "http://127.0.0.1/probe",
            "http://127.1/probe",
            "http://0x7f000001/probe",
            "http://localhost/probe",
            "http://ip6-localhost/probe",
            "http://ip6-loopback/probe",
            "http://localhost.localdomain/probe",
            "http://192.168.1.1/probe",
            "http://[::1]/probe",
            "http://[::127.0.0.1]/probe",
            "http://[::ffff:0:127.0.0.1]/probe",
            "http://[64:ff9b::127.0.0.1]/probe",
            "http://[64:ff9b:1::1]/probe",
            "http://[2002:7f00:1::]/probe",
            "http://[fec0::1]/probe",
            "http://[100::1]/probe",
            "example.com/generate_204",
        ] {
            let r_proxy = http_roundtrip(
                addr,
                &format!(
                    "GET /proxies/direct/delay?url={bad_url}&timeout=500 HTTP/1.1\r\nHost: localhost\r\n\r\n"
                ),
            )
            .await;
            assert!(
                r_proxy.starts_with("HTTP/1.1 400"),
                "proxy delay should reject {bad_url}, got: {r_proxy}"
            );

            let r_group = http_roundtrip(
                addr,
                &format!(
                    "GET /group/sel/delay?url={bad_url}&timeout=500 HTTP/1.1\r\nHost: localhost\r\n\r\n"
                ),
            )
            .await;
            assert!(
                r_group.starts_with("HTTP/1.1 400"),
                "group delay should reject {bad_url}, got: {r_group}"
            );
        }

        let r_missing = http_roundtrip(
            addr,
            "GET /proxies/nonexistent/delay?url=http://www.gstatic.com/generate_204&timeout=500 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            r_missing.starts_with("HTTP/1.1 404"),
            "unknown proxy delay must return 404, got: {r_missing}"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn http_parser_and_204_response_hardening() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"},
                    {"type": "selector", "tag": "sel", "outbounds": ["direct", "block"], "default": "direct"}
                ]
            }"#,
        )
        .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            None,
            Arc::clone(&outbounds),
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        // 1. Bare LF in headers -> 400
        let r = http_roundtrip(addr, "GET /version HTTP/1.1\nHost: localhost\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 400"), "bare LF: {r}");

        // 2. Space before colon in header name -> 400
        let r = http_roundtrip(addr, "GET /version HTTP/1.1\r\nHost : localhost\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 400"), "obs-fold/space header: {r}");

        // 3. Extra tokens in request-line -> 400
        let r = http_roundtrip(
            addr,
            "GET /version extra HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "extra req-line token: {r}");

        // 3b. Missing Host on HTTP/1.1 -> 400; duplicate Host -> 400 (RFC 9112 §3.2)
        let r = http_roundtrip(addr, "GET /version HTTP/1.1\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 400"), "missing Host: {r}");
        let r = http_roundtrip(addr, "GET /version HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 400"), "duplicate Host: {r}");
        let r = http_roundtrip(addr, "GET /version HTTP/1.0\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 200"), "HTTP/1.0 without Host: {r}");

        // 4. Invalid UTF-8 in header -> 400
        let r = http_roundtrip_bytes(
            addr,
            b"GET /version HTTP/1.1\r\nHost: local\xffhost\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "invalid utf8: {r}");

        // 5. Header block exceeding MAX_API_HEADER_BYTES -> 431
        let big_hdr = format!(
            "GET /version HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(MAX_API_HEADER_BYTES + 64)
        );
        let r = http_roundtrip(addr, &big_hdr).await;
        assert!(r.starts_with("HTTP/1.1 431"), "oversize header: {r}");

        // 6. Conflicting CL + TE even on OPTIONS -> 400
        let r = http_roundtrip(
            addr,
            "OPTIONS /version HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "OPTIONS CL+TE: {r}");

        // 6b. Transfer-Encoding on HTTP/1.0 -> 400 (RFC 9112 §6.1/§6.3)
        let r = http_roundtrip(
            addr,
            "POST /version HTTP/1.0\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "HTTP/1.0 TE: {r}");

        // 6c. Non-ASCII Unicode whitespace (NBSP U+00A0) in Content-Length / Transfer-Encoding must NOT be trimmed as OWS
        let r = http_roundtrip(
            addr,
            "POST /version HTTP/1.1\r\nHost: localhost\r\nContent-Length: \u{00a0}0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "NBSP CL: {r}");
        let r = http_roundtrip(
            addr,
            "POST /version HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: \u{00a0}chunked\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 501"), "NBSP TE: {r}");

        // 7. WebSocket upgrade carrying body framing -> 400
        let r = http_roundtrip(
            addr,
            "GET /traffic HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nContent-Length: 4\r\n\r\ntest",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "WS with CL: {r}");

        // 7b. WebSocket Upgrade on HTTP/1.0 MUST be ignored (RFC 9110 §7.8 / RFC 6455 §4.2.1)
        let r = http_roundtrip(
            addr,
            "GET /version HTTP/1.0\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 200"),
            "HTTP/1.0 WS upgrade must not return 101: {r}"
        );

        // 8. 204 No Content MUST NOT include Content-Length
        let r_opt =
            http_roundtrip(addr, "OPTIONS /version HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(r_opt.starts_with("HTTP/1.1 204"), "OPTIONS 204: {r_opt}");
        assert!(
            !r_opt.to_ascii_lowercase().contains("content-length"),
            "204 must omit Content-Length: {r_opt}"
        );

        // 9. PUT /proxies/sel switches selector via spawn_blocking and omits Content-Length on 204
        let put_body = r#"{"name":"block"}"#;
        let r_put = http_roundtrip(
            addr,
            &format!(
                "PUT /proxies/sel HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{put_body}",
                put_body.len()
            ),
        )
        .await;
        assert!(
            r_put.starts_with("HTTP/1.1 204"),
            "PUT selector 204: {r_put}"
        );
        assert!(
            !r_put.to_ascii_lowercase().contains("content-length"),
            "PUT 204 must omit Content-Length: {r_put}"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn websocket_rejects_reserved_opcode_and_extended_control_frame() {
        let cfg: Config =
            serde_json::from_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}]}"#)
                .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            None,
            outbounds,
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (s, _) = listener.accept().await.unwrap();
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        for bad_frame in [
            // Reserved opcode 0x3 (masked, len=0)
            [0x83u8, 0x80, 0x11, 0x22, 0x33, 0x44].as_slice(),
            // Ping control frame (0x9) with illegal extended length len7 == 126 encoding length 0 <= 125
            [0x89u8, 0xFE, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44].as_slice(),
            // Data frame (0x1) with non-minimal 16-bit length encoding (len7=126, plen=5 < 126)
            [
                0x81u8, 0xFE, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0,
            ]
            .as_slice(),
            // Data frame (0x1) with non-minimal 64-bit length encoding (len7=127, plen=5 <= 65535)
            [
                0x81u8, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x11, 0x22, 0x33,
                0x44, 0, 0, 0, 0, 0,
            ]
            .as_slice(),
        ] {
            let mut cli = TcpStream::connect(addr).await.unwrap();
            cli.write_all(
                b"GET /traffic HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
            let mut head = Vec::new();
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut b = [0u8; 1];
                cli.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
            let _ = read_ws_text_frame(&mut cli).await;

            cli.write_all(bad_frame).await.unwrap();
            let mut drain = Vec::new();
            let res = tokio::time::timeout(Duration::from_secs(2), cli.read_to_end(&mut drain))
                .await
                .expect("server must close WS on protocol violation");
            assert!(res.is_ok());
        }

        srv_task.await.unwrap();
    }

    #[cfg(feature = "scout")]
    #[tokio::test]
    async fn scout_sse_stale_since_id_delivers_live_done_and_closes() {
        let cfg: Config =
            serde_json::from_str(r#"{"outbounds": [{"type": "direct", "tag": "direct"}]}"#)
                .unwrap();
        let outbounds = OutboundRegistry::from_config(&cfg).unwrap();
        let router = Arc::new(Router::from_config(&cfg, None).unwrap());
        let state = Arc::new(ClashApiState::new(
            "awgm-core test".to_string(),
            None,
            outbounds,
            router,
            StatsRegistry::new(),
            LogBroadcaster::new(16),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st_srv);
                tokio::spawn(async move {
                    let _ = handle_http_conn(s, st).await;
                });
            }
        });

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let start_body = format!(
            r#"{{"mode":"masque","timeout_ms":5000,"masque":{{"candidates":[{{"transport":"h3","endpoint":"127.0.0.1","port":{port}}}]}}}}"#
        );
        let r_start = http_roundtrip(
            addr,
            &format!(
                "POST /v1/scout/start HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{start_body}",
                start_body.len()
            ),
        )
        .await;
        assert!(r_start.starts_with("HTTP/1.1 202"), "start: {r_start}");

        // Subscribe with a stale/huge Last-Event-ID while scan is running (follow=false).
        let sse_task = tokio::spawn(async move {
            http_roundtrip(
                addr,
                "GET /v1/scout/stream HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: 999999\r\n\r\n",
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let r_stop = http_roundtrip(
            addr,
            "POST /v1/scout/stop HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(r_stop.starts_with("HTTP/1.1 200"), "stop: {r_stop}");

        let sse_resp = tokio::time::timeout(Duration::from_secs(3), sse_task)
            .await
            .expect("SSE stream must close cleanly on done despite stale Last-Event-ID")
            .unwrap();
        assert!(
            sse_resp.contains("event: done"),
            "SSE stream must deliver terminal done event: {sse_resp}"
        );

        drop(silent);
        srv_task.abort();
    }
}
