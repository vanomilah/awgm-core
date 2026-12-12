use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use awgm_proto::config::{InboundConfig, InboundUser};
use awgm_proto::{Network, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::{
    InboundRuntime, canonicalize_inbound_target, normalize_sockaddr, parse_listen_addr, relay_tcp,
};
use crate::socks::handle_socks5_stream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run_http_or_mixed_inbound(
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    mixed: bool,
) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind inbound '{}' on {}", cfg.tag, bind_addr))?;
    serve_http_or_mixed_listener(listener, cfg, rt, mixed).await
}

pub async fn serve_http_or_mixed_listener(
    listener: TcpListener,
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
    mixed: bool,
) -> Result<()> {
    let bind_addr = listener.local_addr()?;
    let kind = if mixed { "Mixed (SOCKS5+HTTP)" } else { "HTTP" };
    log::info!("{} inbound '{}' listening on {}", kind, cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset => continue,
                _ => {
                    log::warn!("{} inbound '{}' accept error: {e}; retrying", kind, cfg.tag);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let res = if mixed {
                let mut first = [0u8; 1];
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first)).await {
                    Ok(Ok(_)) if first[0] == 0x05 => {
                        handle_socks5_stream(stream, peer, &cfg_c, rt_c, true).await
                    }
                    Ok(Ok(_)) => {
                        handle_http_stream(stream, peer, &cfg_c, rt_c, Some(first[0])).await
                    }
                    Ok(Err(e)) => Err(e.into()),
                    Err(_) => Err(anyhow::anyhow!("mixed inbound handshake timeout")),
                }
            } else {
                handle_http_stream(stream, peer, &cfg_c, rt_c, None).await
            };
            if let Err(e) = res {
                log::debug!("http/mixed {} error: {e:#}", peer);
            }
        });
    }
}

/// Constant-time HTTP `Proxy-Authorization: Basic <b64>` validator (C1).
pub(crate) fn verify_http_proxy_auth(auth_header: Option<&str>, users: &[InboundUser]) -> bool {
    if users.is_empty() {
        return true;
    }
    let Some(hdr) = auth_header else {
        return false;
    };
    let mut parts = hdr.split_whitespace();
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) =
        base64::engine::general_purpose::STANDARD.decode(token.trim_matches([' ', '\t']))
    else {
        return false;
    };
    let Ok(cred) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((user, pass)) = cred.split_once(':') else {
        return false;
    };
    let ub = user.as_bytes();
    let pb = pass.as_bytes();
    users.iter().any(|u| {
        let eu = u.username.as_bytes();
        let ep = u.password.as_bytes();
        ub.len() == eu.len() && pb.len() == ep.len() && bool::from(ub.ct_eq(eu) & pb.ct_eq(ep))
    })
}

async fn handle_http_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    first_byte: Option<u8>,
) -> Result<()> {
    let mut header_buf = Vec::with_capacity(2048);
    if let Some(b) = first_byte {
        header_buf.push(b);
    }

    let header_end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = find_crlf_crlf(&header_buf) {
                return Ok::<usize, anyhow::Error>(pos);
            }
            if header_buf.len() > 16_384 {
                bail!("HTTP request header too large");
            }
            let mut tmp = [0u8; 2048];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("EOF before HTTP headers complete");
            }
            header_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .context("HTTP proxy handshake timeout")??;

    let head_bytes = &header_buf[..header_end];
    let leftover = header_buf[header_end + 4..].to_vec();
    let head_str = std::str::from_utf8(head_bytes).context("invalid UTF-8 HTTP header")?;
    if !validate_http_head_lines(head_str) {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        bail!("malformed HTTP header lines (bare CR/LF or invalid header name)");
    }
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty HTTP request"))?;

    // C1: Enforce Proxy-Authorization when `users` is configured on HTTP or Mixed inbound.
    if !cfg.users.is_empty() {
        let mut proxy_auth: Option<&str> = None;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("proxy-authorization")
            {
                proxy_auth = Some(v.trim_matches([' ', '\t']));
                break;
            }
        }
        if !verify_http_proxy_auth(proxy_auth, &cfg.users) {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"awgm-core\"\r\n\
                      Content-Length: 0\r\n\
                      Connection: close\r\n\r\n",
                )
                .await;
            bail!("HTTP proxy authentication failed");
        }
    }

    let Ok((method, target_str, version)) = parse_http_request_line(request_line) else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        bail!("malformed HTTP request line");
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Ok(target) = parse_http_connect_target(target_str) else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            bail!("invalid HTTP CONNECT target '{target_str}'");
        };
        let sniff_enabled = cfg.sniff || rt.router.sniff_config(&cfg.tag, Network::Tcp).is_some();
        let decision = rt.router.route_peek(&MatchContext {
            inbound: cfg.tag.clone(),
            network: Network::Tcp,
            source_ip: Some(peer.ip()),
            target: target.clone(),
            protocol: None,
            sniffed_domain: None,
        });
        if decision.action == RouteAction::Reject
            && !(target.domain().is_none() && decision.needs_sniff && sniff_enabled)
        {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Ok(());
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let init = if leftover.is_empty() {
            None
        } else {
            Some(leftover)
        };
        return relay_tcp(
            rt,
            &cfg.tag,
            "http",
            peer,
            stream,
            target,
            init,
            cfg.sniff,
            cfg.sniff_override_destination,
        )
        .await;
    }

    let (host_port, origin_path, is_absolute): (&str, std::borrow::Cow<'_, str>, bool) =
        if let Some((h, p)) = split_http_absolute_url(target_str) {
            (h, p, true)
        } else {
            // Non-absolute plain HTTP requests MUST be valid origin-form (`/...`) or `OPTIONS *`.
            if !target_str.starts_with('/') && !(method == "OPTIONS" && target_str == "*") {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                bail!("unsupported non-origin-form HTTP target '{target_str}'");
            }
            let mut host_hdr: Option<&str> = None;
            let mut host_count = 0usize;
            for line in head_str.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("host")
                {
                    host_count += 1;
                    host_hdr = Some(v.trim_matches([' ', '\t']));
                }
            }
            if host_count != 1 {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                bail!("origin-form HTTP request must contain exactly one Host header");
            }
            (
                host_hdr.unwrap_or(""),
                std::borrow::Cow::Borrowed(target_str),
                false,
            )
        };

    let Ok(target) = parse_http_authority(host_port, 80) else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        bail!("invalid HTTP proxy request target authority '{host_port}'");
    };

    let Ok((rebuilt, body_mode, is_upgrade)) = rebuild_plain_http_request(
        method,
        &origin_path,
        version,
        head_str,
        &leftover,
        is_absolute.then_some(host_port.trim_matches([' ', '\t'])),
    ) else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        bail!("ambiguous or invalid HTTP proxy request framing");
    };

    // M5 + H2: Enforce strict single-request body framing (both Content-Length and chunked)
    // and wake `up_fut` immediately on origin response EOF so keep-alive / pipelined follow-up
    // requests (and Proxy-Authorization headers) can NEVER leak to the origin server.
    // Upgrade requests only transition to `ReqBodyMode::Tunnel` once the origin actually replies
    // `HTTP/1.x 101 ` (RFC 9110 §7.8).
    let guarded = SingleHttpReqStream {
        inner: stream,
        body_mode,
        upgrade_state: if is_upgrade {
            UpgradeState::Pending {
                head: Vec::with_capacity(32),
                skip_interim_tail: false,
                tail_match: 0,
                client_has_buffered: false,
            }
        } else {
            UpgradeState::None
        },
        resp_done: false,
        discarded_bytes: 0,
        read_waker: None,
    };

    relay_tcp(
        rt,
        &cfg.tag,
        "http",
        peer,
        guarded,
        target,
        Some(rebuilt),
        cfg.sniff,
        cfg.sniff_override_destination,
    )
    .await
}

fn is_http_token_byte(b: u8) -> bool {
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

/// Strictly parses RFC 9112 §3 `method SP request-target SP HTTP-version` (exact 3 SP-delimited tokens).
fn parse_http_request_line(request_line: &str) -> Result<(&str, &str, &str)> {
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target_str), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("HTTP request line must contain exactly 3 SP-delimited tokens");
    };
    if method.is_empty() || !method.bytes().all(is_http_token_byte) {
        bail!("invalid HTTP method");
    }
    if target_str.is_empty() || target_str.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid HTTP request target");
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        bail!("unsupported HTTP version '{version}'");
    }
    Ok((method, target_str, version))
}

/// Validates and parses an HTTP authority (`host[:port]` or `[ipv6][:port]`),
/// rejecting empty hosts, control/whitespace chars, `@` userinfo, path separators,
/// port 0, and malformed host:port tokens, and canonicalizing trailing-dot/IPv6 literals.
fn parse_http_authority(raw: &str, default_port: u16) -> Result<TargetAddr> {
    let s = raw.trim_matches([' ', '\t']);
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        bail!("empty or invalid HTTP authority");
    }
    let target = if let Some(after_open) = s.strip_prefix('[') {
        if let Some(ip_str) = after_open.strip_suffix(']') {
            let ip: std::net::Ipv6Addr = ip_str
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid IPv6 authority '{s}'"))?;
            TargetAddr::Ip(SocketAddr::new(std::net::IpAddr::V6(ip), default_port))
        } else {
            TargetAddr::parse_host_port(s)?
        }
    } else if s.contains(':') {
        TargetAddr::parse_host_port(s)?
    } else {
        TargetAddr::from_host_port(s, default_port)
    };
    if target.port() == 0 {
        bail!("HTTP port cannot be 0");
    }
    canonicalize_inbound_target(target)
}

/// Validates and parses an HTTP `CONNECT` authority (`host:port` or bare host -> `:443`),
/// rejecting empty hosts, port 0, and malformed host:port tokens.
fn parse_http_connect_target(raw: &str) -> Result<TargetAddr> {
    parse_http_authority(raw, 443)
}

/// Splits an absolute `http://` proxy request target (case-insensitive scheme), handling both
/// `http://host/path` and `http://host?query` without leaking `?query` into the hostname.
fn split_http_absolute_url(target_str: &str) -> Option<(&str, std::borrow::Cow<'_, str>)> {
    if target_str.len() < 7 || !target_str[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target_str[7..];
    match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => {
            Some((&rest[..idx], std::borrow::Cow::Borrowed(&rest[idx..])))
        }
        Some(idx) => Some((
            &rest[..idx],
            std::borrow::Cow::Owned(format!("/{}", &rest[idx..])),
        )),
        None => Some((rest, std::borrow::Cow::Borrowed("/"))),
    }
}

/// Validates RFC 9112 §5.1 HTTP header syntax: no bare `\r`/`\n` or ASCII control characters
/// in request line or header values (except HTAB in values), and strictly valid token bytes in
/// header field names (preventing request smuggling / parser differentials).
fn validate_http_head_lines(head_str: &str) -> bool {
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return false;
    };
    if req_line.is_empty() || req_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    for line in lines {
        if line.contains(['\r', '\n']) {
            return false;
        }
        let Some((name, val)) = line.split_once(':') else {
            return false;
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return false;
        }
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return false;
        }
    }
    true
}

#[derive(Debug, PartialEq, Eq)]
enum ReqBodyMode {
    Tunnel,
    Fixed(u64),
    Chunked(ChunkedTracker),
}

#[derive(Debug, PartialEq, Eq)]
enum ChunkedState {
    SizeLine,
    Data(u64),
    DataCr,
    DataLf,
    Trailers { at_line_start: bool, saw_cr: bool },
    Done,
}

#[derive(Debug, PartialEq, Eq)]
struct ChunkedTracker {
    state: ChunkedState,
    line_buf: Vec<u8>,
}

impl ChunkedTracker {
    fn new() -> Self {
        Self {
            state: ChunkedState::SizeLine,
            line_buf: Vec::new(),
        }
    }

    /// Consumes bytes belonging to a single HTTP/1.1 chunked body and returns
    /// `(bytes_consumed_for_this_body, body_complete)`. Any bytes after `consumed` belong to a
    /// pipelined follow-up request and MUST NOT be forwarded to the first origin.
    fn feed(&mut self, data: &[u8]) -> io::Result<(usize, bool)> {
        let mut i = 0;
        while i < data.len() {
            match self.state {
                ChunkedState::Done => return Ok((i, true)),
                ChunkedState::SizeLine => {
                    let b = data[i];
                    i += 1;
                    if b == b'\n' {
                        if self.line_buf.last() != Some(&b'\r') {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "bare LF in chunk size line",
                            ));
                        }
                        self.line_buf.pop();
                        let line = std::str::from_utf8(&self.line_buf).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 chunk size")
                        })?;
                        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "control character or bare CR in chunk size line",
                            ));
                        }
                        // L1: RFC 9112 §7.1 `chunk-size = 1*HEXDIG` (no leading whitespace, no +/- sign)
                        let hex_part = match line.split_once(';') {
                            Some((sz_s, _)) => sz_s.trim_end_matches([' ', '\t']),
                            None => line,
                        };
                        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid chunk size syntax",
                            ));
                        }
                        let sz = u64::from_str_radix(hex_part, 16).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid hex chunk size")
                        })?;
                        self.line_buf.clear();
                        if sz == 0 {
                            self.state = ChunkedState::Trailers {
                                at_line_start: true,
                                saw_cr: false,
                            };
                        } else {
                            self.state = ChunkedState::Data(sz);
                        }
                    } else {
                        if self.line_buf.len() >= 1024 {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "chunk size line too long",
                            ));
                        }
                        self.line_buf.push(b);
                    }
                }
                ChunkedState::Data(rem) => {
                    let avail = (data.len() - i) as u64;
                    let take = rem.min(avail) as usize;
                    i += take;
                    let left = rem - take as u64;
                    self.state = if left == 0 {
                        ChunkedState::DataCr
                    } else {
                        ChunkedState::Data(left)
                    };
                }
                ChunkedState::DataCr => {
                    if data[i] != b'\r' {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected CR after chunk data",
                        ));
                    }
                    i += 1;
                    self.state = ChunkedState::DataLf;
                }
                ChunkedState::DataLf => {
                    if data[i] != b'\n' {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "expected LF after chunk data",
                        ));
                    }
                    i += 1;
                    self.state = ChunkedState::SizeLine;
                }
                ChunkedState::Trailers {
                    at_line_start,
                    saw_cr,
                } => {
                    let b = data[i];
                    i += 1;
                    if saw_cr {
                        if b != b'\n' {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "bare CR in chunk trailers",
                            ));
                        }
                        if at_line_start {
                            self.state = ChunkedState::Done;
                            return Ok((i, true));
                        }
                        self.state = ChunkedState::Trailers {
                            at_line_start: true,
                            saw_cr: false,
                        };
                    } else if b == b'\r' {
                        self.state = ChunkedState::Trailers {
                            at_line_start,
                            saw_cr: true,
                        };
                    } else if b == b'\n' {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "bare LF in chunk trailers",
                        ));
                    } else {
                        self.state = ChunkedState::Trailers {
                            at_line_start: false,
                            saw_cr: false,
                        };
                    }
                }
            }
        }
        Ok((i, matches!(self.state, ChunkedState::Done)))
    }
}

/// Rewrites a plain HTTP proxy request for forwarding to the origin server:
/// strips `Proxy-*`, `Connection`, `Keep-Alive`, and any hop-by-hop headers named in `Connection`,
/// appends `Connection: close` (unless a valid `Connection: Upgrade` + `Upgrade` is requested),
/// and returns the exact body framing tracker.
fn rebuild_plain_http_request(
    method: &str,
    origin_path: &str,
    version: &str,
    head_str: &str,
    leftover: &[u8],
    override_host: Option<&str>,
) -> Result<(Vec<u8>, ReqBodyMode, bool)> {
    if !validate_http_head_lines(head_str) {
        bail!("malformed HTTP header lines");
    }

    let mut hop_headers: Vec<String> = Vec::new();
    let mut conn_has_upgrade = false;
    let mut has_upgrade_hdr = false;
    let mut te_codings: Vec<String> = Vec::new();
    let mut content_length: Option<u64> = None;
    let mut host_count: usize = 0;

    for line in head_str.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim_matches([' ', '\t']);
            let val = v.trim_matches([' ', '\t']);
            if key.eq_ignore_ascii_case("host") {
                host_count += 1;
            } else if key.eq_ignore_ascii_case("connection") {
                for tok in val.split(',') {
                    let t = tok.trim_matches([' ', '\t']).to_ascii_lowercase();
                    if t == "upgrade" {
                        conn_has_upgrade = true;
                    } else if matches!(t.as_str(), "content-length" | "transfer-encoding" | "host")
                    {
                        // M1: Never allow Connection to strip end-to-end framing or routing headers.
                        bail!("Connection header cannot nominate end-to-end header '{t}'");
                    } else if !t.is_empty() {
                        hop_headers.push(t);
                    }
                }
            } else if key.eq_ignore_ascii_case("upgrade") && !val.is_empty() {
                has_upgrade_hdr = true;
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                // M2: Collect every transfer-coding across all TE headers in strict order.
                for tok in val.split(',') {
                    let t = tok.trim_matches([' ', '\t']).to_ascii_lowercase();
                    if t.is_empty() {
                        bail!("empty transfer-coding in Transfer-Encoding header");
                    }
                    te_codings.push(t);
                }
            } else if key.eq_ignore_ascii_case("content-length") {
                // L1: RFC 9110 §8.6 `Content-Length = 1*DIGIT` (no leading `+` sign).
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("invalid Content-Length header");
                }
                let parsed = val
                    .parse::<u64>()
                    .context("invalid Content-Length header")?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    bail!("conflicting Content-Length headers");
                }
                content_length = Some(parsed);
            }
        }
    }
    if host_count > 1 || (override_host.is_none() && host_count == 0) {
        bail!("invalid Host header count ({host_count})");
    }
    let has_transfer_encoding = !te_codings.is_empty();
    if has_transfer_encoding && content_length.is_some() {
        bail!("conflicting Transfer-Encoding and Content-Length");
    }
    if has_transfer_encoding {
        let chunked_count = te_codings
            .iter()
            .filter(|t| t.as_str() == "chunked")
            .count();
        if chunked_count != 1 || te_codings.last().map(|s| s.as_str()) != Some("chunked") {
            bail!("Transfer-Encoding must end with a single 'chunked' coding");
        }
    }
    let is_upgrade = conn_has_upgrade && has_upgrade_hdr;

    let mut rebuilt = Vec::with_capacity(head_str.len() + leftover.len() + 64);
    rebuilt.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
    if let Some(host_val) = override_host {
        rebuilt.extend_from_slice(format!("Host: {host_val}\r\n").as_bytes());
    }
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim_matches([' ', '\t']);
            if override_host.is_some() && key.eq_ignore_ascii_case("host") {
                continue;
            }
            let protected = key.eq_ignore_ascii_case("content-length")
                || key.eq_ignore_ascii_case("transfer-encoding")
                || key.eq_ignore_ascii_case("host")
                || (is_upgrade && key.eq_ignore_ascii_case("upgrade"));
            if !protected
                && (key.eq_ignore_ascii_case("proxy-connection")
                    || key.eq_ignore_ascii_case("proxy-authorization")
                    || key.eq_ignore_ascii_case("keep-alive")
                    || key.eq_ignore_ascii_case("connection")
                    || hop_headers.iter().any(|h| key.eq_ignore_ascii_case(h)))
            {
                continue;
            }
        }
        rebuilt.extend_from_slice(line.as_bytes());
        rebuilt.extend_from_slice(b"\r\n");
    }
    if is_upgrade {
        rebuilt.extend_from_slice(b"Connection: close, Upgrade\r\n");
    } else {
        rebuilt.extend_from_slice(b"Connection: close\r\n");
    }
    rebuilt.extend_from_slice(b"\r\n");

    let body_mode = if has_transfer_encoding {
        let mut tracker = ChunkedTracker::new();
        let (consumed, done) = tracker.feed(leftover)?;
        rebuilt.extend_from_slice(&leftover[..consumed]);
        if done {
            ReqBodyMode::Fixed(0)
        } else {
            ReqBodyMode::Chunked(tracker)
        }
    } else if let Some(cl) = content_length {
        // M3: Take min in u64 before narrowing to usize (safe on 32-bit MIPS when cl >= 4 GiB).
        let take = cl.min(leftover.len() as u64) as usize;
        rebuilt.extend_from_slice(&leftover[..take]);
        ReqBodyMode::Fixed(cl - take as u64)
    } else {
        // No body declared: discard any pipelined bytes so follow-up requests never leak.
        ReqBodyMode::Fixed(0)
    };

    Ok((rebuilt, body_mode, is_upgrade))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeStatusVerdict {
    Confirmed101,
    Interim1xx,
    Rejected,
}

enum UpgradeState {
    None,
    Pending {
        head: Vec<u8>,
        skip_interim_tail: bool,
        tail_match: u8,
        client_has_buffered: bool,
    },
    Confirmed,
    Rejected,
}

fn classify_upgrade_response_status(head: &[u8]) -> Option<UpgradeStatusVerdict> {
    let line_end = head.iter().position(|&b| b == b'\n');
    if head.len() < 13 && line_end.is_none() {
        return None;
    }
    if head.len() >= 13
        && head[..7].eq_ignore_ascii_case(b"http/1.")
        && head[7].is_ascii_digit()
        && head[8] == b' '
        && head[9].is_ascii_digit()
        && head[10].is_ascii_digit()
        && head[11].is_ascii_digit()
        && matches!(head[12], b' ' | b'\r' | b'\n')
    {
        if &head[9..12] == b"101" {
            return Some(UpgradeStatusVerdict::Confirmed101);
        }
        if head[9] == b'1' {
            return Some(UpgradeStatusVerdict::Interim1xx);
        }
    }
    Some(UpgradeStatusVerdict::Rejected)
}

fn advance_crlf_crlf(state: &mut u8, b: u8) -> bool {
    *state = match (*state, b) {
        (0, b'\r') => 1,
        (1, b'\n') => 2,
        (2, b'\r') => 3,
        (3, b'\n') => 4,
        (_, b'\r') => 1,
        _ => 0,
    };
    *state == 4
}

fn feed_upgrade_response_bytes(state: &mut UpgradeState, data: &[u8]) -> Option<bool> {
    let mut pos = 0usize;
    while pos < data.len() {
        let UpgradeState::Pending {
            head,
            skip_interim_tail,
            tail_match,
            ..
        } = state
        else {
            return None;
        };
        if *skip_interim_tail {
            if advance_crlf_crlf(tail_match, data[pos]) {
                *skip_interim_tail = false;
                *tail_match = 0;
                head.clear();
            }
            pos += 1;
            continue;
        }
        head.push(data[pos]);
        pos += 1;
        if let Some(verdict) = classify_upgrade_response_status(head) {
            match verdict {
                UpgradeStatusVerdict::Confirmed101 => {
                    *state = UpgradeState::Confirmed;
                    return Some(true);
                }
                UpgradeStatusVerdict::Rejected => {
                    *state = UpgradeState::Rejected;
                    return Some(false);
                }
                UpgradeStatusVerdict::Interim1xx => {
                    // RFC 9110 §15.2: skip interim `1xx` header block (e.g. `100 Continue`,
                    // `103 Early Hints`) through `\r\n\r\n`, then inspect the next status line.
                    *tail_match = 0;
                    let mut ended = false;
                    for &hb in head.iter() {
                        if advance_crlf_crlf(tail_match, hb) {
                            ended = true;
                            break;
                        }
                    }
                    if ended {
                        *skip_interim_tail = false;
                        *tail_match = 0;
                        head.clear();
                    } else {
                        *skip_interim_tail = true;
                        head.clear();
                    }
                }
            }
        }
    }
    None
}

struct SingleHttpReqStream {
    inner: TcpStream,
    body_mode: ReqBodyMode,
    upgrade_state: UpgradeState,
    resp_done: bool,
    discarded_bytes: usize,
    read_waker: Option<Waker>,
}

impl AsyncRead for SingleHttpReqStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.resp_done {
            return Poll::Ready(Ok(()));
        }
        match &mut this.body_mode {
            ReqBodyMode::Tunnel => {
                this.read_waker = Some(cx.waker().clone());
                Pin::new(&mut this.inner).poll_read(cx, buf)
            }
            ReqBodyMode::Fixed(0) => {
                // If an Upgrade was requested, wait for the origin's status line before either
                // switching to `Tunnel` (on 101) or discarding follow-up requests (on non-101),
                // while still detecting early client disconnect via non-destructive `poll_peek`.
                if let UpgradeState::Pending {
                    ref mut client_has_buffered,
                    ..
                } = this.upgrade_state
                {
                    this.read_waker = Some(cx.waker().clone());
                    if !*client_has_buffered {
                        let mut peek = [0u8; 1];
                        let mut pbuf = ReadBuf::new(&mut peek);
                        match this.inner.poll_peek(cx, &mut pbuf) {
                            Poll::Pending => {}
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                            Poll::Ready(Ok(_)) => {
                                *client_has_buffered = true;
                            }
                        }
                    }
                    return Poll::Pending;
                }
                // Drain/discard a bounded slice of pipelined client bytes per poll so `BiLock`
                // (from `tokio::io::split`) is never starved and response delivery / shutdown can proceed.
                const MAX_DISCARD_PER_POLL: usize = 4096;
                const MAX_DISCARD_TOTAL: usize = 64 * 1024;
                this.read_waker = Some(cx.waker().clone());
                let mut discard = [0u8; 1024];
                let mut polled_bytes = 0usize;
                while polled_bytes < MAX_DISCARD_PER_POLL {
                    let mut dbuf = ReadBuf::new(&mut discard);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut dbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = dbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            polled_bytes += n;
                            this.discarded_bytes = this.discarded_bytes.saturating_add(n);
                            if this.discarded_bytes >= MAX_DISCARD_TOTAL {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            ReqBodyMode::Fixed(rem) => {
                this.read_waker = Some(cx.waker().clone());
                let limit = (*rem).min(buf.remaining() as u64) as usize;
                let dst = buf.initialize_unfilled_to(limit);
                let mut sub = ReadBuf::new(dst);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        buf.advance(n);
                        *rem -= n as u64;
                        Poll::Ready(Ok(()))
                    }
                }
            }
            ReqBodyMode::Chunked(tracker) => {
                this.read_waker = Some(cx.waker().clone());
                let limit = buf.remaining();
                let dst = buf.initialize_unfilled_to(limit);
                let mut sub = ReadBuf::new(dst);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = sub.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        let (consumed, done) = match tracker.feed(filled) {
                            Ok(v) => v,
                            Err(e) => return Poll::Ready(Err(e)),
                        };
                        buf.advance(consumed);
                        if done {
                            this.body_mode = ReqBodyMode::Fixed(0);
                        }
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SingleHttpReqStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
            && let Some(confirmed) = feed_upgrade_response_bytes(&mut this.upgrade_state, &buf[..n])
        {
            if confirmed {
                this.body_mode = ReqBodyMode::Tunnel;
            }
            if let Some(w) = this.read_waker.take() {
                w.wake();
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !matches!(this.body_mode, ReqBodyMode::Tunnel) {
            this.resp_done = true;
            if let Some(w) = this.read_waker.take() {
                w.wake();
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_proxy_auth_enforced_strictly() {
        let users = vec![InboundUser {
            username: "admin".to_string(),
            password: "s3cret:pass".to_string(),
        }];
        let good = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:s3cret:pass")
        );
        let bad = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:wrong")
        );
        assert!(verify_http_proxy_auth(Some(&good), &users));
        assert!(!verify_http_proxy_auth(Some(&bad), &users));
        assert!(!verify_http_proxy_auth(None, &users));
        assert!(!verify_http_proxy_auth(Some("Bearer xyz"), &users));
        assert!(verify_http_proxy_auth(None, &[]));
    }

    #[test]
    fn plain_http_strips_proxy_auth_forces_close_and_drops_pipelined_second_req() {
        let head = "GET http://a.example/x HTTP/1.1\r\n\
Host: a.example\r\n\
Proxy-Authorization: Basic c2VjcmV0\r\n\
Connection: keep-alive, X-Hop\r\n\
X-Hop: secret\r\n\
User-Agent: test";
        let pipelined =
            b"GET http://b.example/ HTTP/1.1\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n";
        let (rebuilt, mode, is_upg) =
            rebuild_plain_http_request("GET", "/x", "HTTP/1.1", head, pipelined, Some("a.example"))
                .unwrap();
        let s = String::from_utf8(rebuilt).unwrap();
        assert!(s.starts_with("GET /x HTTP/1.1\r\nHost: a.example\r\n"));
        assert!(!s.contains("Proxy-Authorization"));
        assert!(!s.contains("X-Hop"));
        assert!(!s.contains("b.example"));
        assert!(s.contains("Connection: close\r\n"));
        assert_eq!(mode, ReqBodyMode::Fixed(0));
        assert!(!is_upg);

        // Absolute-form request overrides mismatched Host header and synthesizes missing Host
        let mismatch =
            "GET http://allowed.example/p HTTP/1.1\r\nHost: blocked.example\r\nUser-Agent: x";
        let (rebuilt_m, _, _) = rebuild_plain_http_request(
            "GET",
            "/p",
            "HTTP/1.1",
            mismatch,
            b"",
            Some("allowed.example"),
        )
        .unwrap();
        let sm = String::from_utf8(rebuilt_m).unwrap();
        assert!(sm.contains("Host: allowed.example\r\n"));
        assert!(!sm.contains("blocked.example"));

        // Upgrade request strips keep-alive, forces `Connection: close, Upgrade`, drops pipelined
        // bytes before 101, and stays in Fixed(0) until origin confirms `HTTP/1.1 101 `.
        let upg_head = "GET http://ws.example/chat HTTP/1.1\r\n\
Host: ws.example\r\n\
Proxy-Authorization: Basic c2VjcmV0\r\n\
Connection: Upgrade, keep-alive\r\n\
Upgrade: websocket";
        let (rebuilt_u, mode_u, is_upg_u) = rebuild_plain_http_request(
            "GET",
            "/chat",
            "HTTP/1.1",
            upg_head,
            pipelined,
            Some("ws.example"),
        )
        .unwrap();
        let su = String::from_utf8(rebuilt_u).unwrap();
        assert!(is_upg_u);
        assert_eq!(mode_u, ReqBodyMode::Fixed(0));
        assert!(su.contains("Connection: close, Upgrade\r\n"));
        assert!(!su.contains("keep-alive"));
        assert!(!su.contains("Proxy-Authorization"));
        assert!(!su.contains("b.example"));
        assert_eq!(
            classify_upgrade_response_status(b"HTTP/1.1 101 Switching Protocols\r\n"),
            Some(UpgradeStatusVerdict::Confirmed101)
        );
        assert_eq!(
            classify_upgrade_response_status(b"HTTP/1.1 200 OK\r\n"),
            Some(UpgradeStatusVerdict::Rejected)
        );
        // Interim 1xx (e.g. 100 Continue / 103 Early Hints) followed by 101 must still confirm Upgrade.
        let mut upg_st = UpgradeState::Pending {
            head: Vec::new(),
            skip_interim_tail: false,
            tail_match: 0,
            client_has_buffered: false,
        };
        assert_eq!(
            feed_upgrade_response_bytes(
                &mut upg_st,
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n"
            ),
            Some(true)
        );
        let mut upg_st2 = UpgradeState::Pending {
            head: Vec::new(),
            skip_interim_tail: false,
            tail_match: 0,
            client_has_buffered: false,
        };
        assert_eq!(
            feed_upgrade_response_bytes(&mut upg_st2, b"HTTP/1.1 100 Continue\r\n\r\n"),
            None
        );
        assert_eq!(
            feed_upgrade_response_bytes(&mut upg_st2, b"HTTP/1.1 200 OK\r\n"),
            Some(false)
        );

        // Reject ambiguous TE + CL smuggling
        let bad = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 5";
        assert!(rebuild_plain_http_request("POST", "/", "HTTP/1.1", bad, b"", None).is_err());

        // Reject bare LF header smuggling (M4)
        let smuggled = "POST http://a.example/ HTTP/1.1\r\nX-Pad: a\nTransfer-Encoding: chunked\r\nContent-Length: 5";
        assert!(rebuild_plain_http_request("POST", "/", "HTTP/1.1", smuggled, b"", None).is_err());

        // Chunked body stops forwarding at terminal 0\r\n\r\n so pipelined 2nd req never leaks (H2)
        let chunked_head =
            "POST http://a.example/up HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked";
        let chunked_leftover =
            b"5\r\nhello\r\n0\r\n\r\nGET http://evil.example/ HTTP/1.1\r\nProxy-Authorization: Basic secret\r\n\r\n";
        let (rebuilt_c, mode_c, _) = rebuild_plain_http_request(
            "POST",
            "/up",
            "HTTP/1.1",
            chunked_head,
            chunked_leftover,
            None,
        )
        .unwrap();
        let sc = String::from_utf8(rebuilt_c).unwrap();
        assert!(sc.ends_with("5\r\nhello\r\n0\r\n\r\n"));
        assert!(!sc.contains("evil.example"));
        assert!(!sc.contains("Proxy-Authorization"));
        assert_eq!(mode_c, ReqBodyMode::Fixed(0));

        // 4 GiB Content-Length preserves leftover body on 32-bit targets (M3)
        let huge_cl =
            "POST http://a.example/big HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4294967296";
        let (rebuilt_h, mode_h, _) =
            rebuild_plain_http_request("POST", "/big", "HTTP/1.1", huge_cl, b"abcd", None).unwrap();
        assert!(rebuilt_h.ends_with(b"\r\n\r\nabcd"));
        assert_eq!(mode_h, ReqBodyMode::Fixed(4_294_967_292));

        // Reject Connection nominating Content-Length / Transfer-Encoding / Host (M1)
        let conn_cl = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nConnection: Content-Length\r\nContent-Length: 4";
        assert!(
            rebuild_plain_http_request("POST", "/", "HTTP/1.1", conn_cl, b"abcd", None).is_err()
        );

        // Reject TE.TE smuggling (multiple TE headers or duplicate chunked) (M2)
        let te_id = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity";
        assert!(
            rebuild_plain_http_request("POST", "/", "HTTP/1.1", te_id, b"0\r\n\r\n", None).is_err()
        );
        let te_dup = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked, chunked";
        assert!(
            rebuild_plain_http_request("POST", "/", "HTTP/1.1", te_dup, b"0\r\n\r\n", None)
                .is_err()
        );

        // Reject +5 Content-Length and +5 / leading-WS chunk sizes (L1)
        let plus_cl = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: +5";
        assert!(
            rebuild_plain_http_request("POST", "/", "HTTP/1.1", plus_cl, b"hello", None).is_err()
        );
        let mut tr = ChunkedTracker::new();
        assert!(tr.feed(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        let mut tr2 = ChunkedTracker::new();
        assert!(tr2.feed(b" 5\r\nhello\r\n0\r\n\r\n").is_err());

        // Reject duplicate Host headers, header-value CTLs (\x0b/\x0c), and bare CR in chunk extensions
        let dup_host = "GET /admin HTTP/1.1\r\nHost: allowed.example\r\nHost: blocked.example";
        assert!(
            rebuild_plain_http_request("GET", "/admin", "HTTP/1.1", dup_host, b"", None).is_err()
        );
        let no_host = "GET /admin HTTP/1.1\r\nUser-Agent: test";
        assert!(
            rebuild_plain_http_request("GET", "/admin", "HTTP/1.1", no_host, b"", None).is_err()
        );
        let ctl_te =
            "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: \x0bchunked";
        assert!(rebuild_plain_http_request("POST", "/", "HTTP/1.1", ctl_te, b"", None).is_err());
        let ctl_cl = "POST http://a.example/ HTTP/1.1\r\nHost: a.example\r\nContent-Length: \x0c5";
        assert!(
            rebuild_plain_http_request("POST", "/", "HTTP/1.1", ctl_cl, b"hello", None).is_err()
        );
        let mut tr3 = ChunkedTracker::new();
        assert!(tr3.feed(b"5;a\rb\r\nhello\r\n0\r\n\r\n").is_err());
    }

    #[test]
    fn validates_connect_target_and_splits_absolute_http_urls() {
        assert!(parse_http_connect_target("").is_err());
        assert!(parse_http_connect_target(":0").is_err());
        assert!(parse_http_connect_target("example.com:0").is_err());
        assert!(parse_http_authority("example.com:0", 80).is_err());
        assert!(parse_http_authority("example.com:99999", 80).is_err());
        assert!(parse_http_authority("user:pass@example.com", 80).is_err());
        assert_eq!(
            parse_http_authority("192.168.90.1.:80", 80).unwrap(),
            TargetAddr::Ip("192.168.90.1:80".parse().unwrap())
        );
        assert_eq!(
            parse_http_connect_target("127.0.0.1.:443").unwrap(),
            TargetAddr::Ip("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            parse_http_authority("[2001:db8::1]", 80).unwrap(),
            TargetAddr::from_host_port("2001:db8::1", 80)
        );
        assert_eq!(
            parse_http_connect_target("example.com:443").unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert_eq!(
            parse_http_connect_target("example.com").unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );

        let (h1, p1) = split_http_absolute_url("HTTP://example.com:8080?a=1").unwrap();
        assert_eq!(h1, "example.com:8080");
        assert_eq!(p1, "/?a=1");

        let (h2, p2) = split_http_absolute_url("http://example.com/path?x=2").unwrap();
        assert_eq!(h2, "example.com");
        assert_eq!(p2, "/path?x=2");

        // Strict HTTP request-line parsing
        assert_eq!(
            parse_http_request_line("GET /index.html HTTP/1.1").unwrap(),
            ("GET", "/index.html", "HTTP/1.1")
        );
        assert_eq!(
            parse_http_request_line("CONNECT example.com:443 HTTP/1.0").unwrap(),
            ("CONNECT", "example.com:443", "HTTP/1.0")
        );
        assert!(parse_http_request_line("   ").is_err());
        assert!(parse_http_request_line("GET / HTTP/1.1 EXTRA").is_err());
        assert!(parse_http_request_line("GET / BOGUS").is_err());
        assert!(parse_http_request_line("GET\t/\tHTTP/1.1").is_err());
    }
}
