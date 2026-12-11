use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use awgm_proto::TargetAddr;
use portable_atomic::{AtomicU16, AtomicU64, Ordering};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_util::sync::{CancellationToken, DropGuard};
use zeroize::Zeroize;

/// Fixed-size 32-byte secret key that automatically wipes itself on drop,
/// redacts itself in `Debug` output, and compares in constant time.
#[derive(Clone)]
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_all_zero(&self) -> bool {
        bool::from(self.0.ct_eq(&[0u8; 32]))
    }
}

impl From<[u8; 32]> for SecretKey32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl PartialEq for SecretKey32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for SecretKey32 {}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Write all slices in `slices` using vectored I/O (`writev`) so protocol headers and payloads
/// coalesce into a single TCP segment even when `TCP_NODELAY` is enabled.
pub(crate) async fn write_all_vectored<W: AsyncWrite + Unpin>(
    w: &mut W,
    slices: &[&[u8]],
) -> io::Result<()> {
    let mut idx = 0usize;
    let mut offset = 0usize;
    while idx < slices.len() {
        if offset >= slices[idx].len() {
            idx += 1;
            offset = 0;
            continue;
        }
        let mut io_slices = [io::IoSlice::new(&[]); 4];
        let mut count = 0usize;
        for (i, s) in slices[idx..].iter().enumerate() {
            if count >= io_slices.len() {
                break;
            }
            let slice = if i == 0 { &s[offset..] } else { *s };
            if !slice.is_empty() {
                io_slices[count] = io::IoSlice::new(slice);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        let n = w.write_vectored(&io_slices[..count]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole vectored buffer",
            ));
        }
        let mut rem = n;
        while rem > 0 && idx < slices.len() {
            let avail = slices[idx].len() - offset;
            if rem < avail {
                offset += rem;
                rem = 0;
            } else {
                rem -= avail;
                idx += 1;
                offset = 0;
            }
        }
    }
    Ok(())
}

/// Monotonic bidirectional idle-activity tracker (32-bit MIPS safe via `portable_atomic::AtomicU64`).
pub(crate) struct IdleTracker {
    origin: Instant,
    last_activity_ms: AtomicU64,
}

impl IdleTracker {
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let elapsed = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_activity_ms.store(elapsed, Ordering::Release);
    }

    pub(crate) fn remaining(&self, idle_timeout: Duration) -> Option<Duration> {
        let now_ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        let idle_ms = now_ms.saturating_sub(last_ms);
        let limit_ms = idle_timeout.as_millis().min(u64::MAX as u128) as u64;
        if idle_ms >= limit_ms {
            None
        } else {
            Some(Duration::from_millis((limit_ms - idle_ms).max(1)))
        }
    }
}

/// Resolves when `tracker` has had no activity for `idle_timeout`, or returns early if `stop` is cancelled.
pub(crate) async fn wait_idle_expired(
    tracker: &IdleTracker,
    idle_timeout: Duration,
    stop: &CancellationToken,
) {
    loop {
        let Some(rem) = tracker.remaining(idle_timeout) else {
            return;
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(rem) => {}
        }
    }
}

/// Link two cancellation tokens into a single combined token with a `DropGuard`
/// so the internal forwarder task always exits cleanly on scope exit.
/// Short-circuits synchronously if either input token is already cancelled.
pub(crate) fn link_cancellation(
    a: CancellationToken,
    b: CancellationToken,
) -> (CancellationToken, DropGuard) {
    let combined = CancellationToken::new();
    let guard = combined.clone().drop_guard();
    if a.is_cancelled() || b.is_cancelled() {
        combined.cancel();
        return (combined, guard);
    }
    let c1 = combined.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = a.cancelled() => c1.cancel(),
            _ = b.cancelled() => c1.cancel(),
            _ = c1.cancelled() => {}
        }
    });
    (combined, guard)
}

/// Race an I/O future against both `cancel` and a hard timeout `dur`.
/// Returns `None` if `cancel` triggered first, or `Some(io::Result<T>)` otherwise.
pub(crate) async fn cancel_or_timeout<F, T>(
    dur: Duration,
    cancel: &CancellationToken,
    fut: F,
) -> Option<io::Result<T>>
where
    F: Future<Output = io::Result<T>>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => None,
        res = timeout(dur, fut) => match res {
            Ok(inner) => Some(inner),
            Err(_) => Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "I/O operation timed out",
            ))),
        },
    }
}

/// Strictly bounded newline-delimited reader using `fill_buf`/`consume`.
/// Never buffers more than `max_len` bytes (including trailing `\n`).
/// Returns `Ok(None)` on clean EOF before any bytes are read.
pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before newline",
            ));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "line exceeds maximum allowed length",
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        // No `\n` in `buf`; even if the very next byte is `\n`, total length would exceed `max_len`.
        if out.len().saturating_add(buf.len()) >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "line exceeds maximum allowed length",
            ));
        }
        let n = buf.len();
        out.extend_from_slice(buf);
        reader.consume(n);
    }
}

/// Strip `\r\n` (or bare `\n` if `require_crlf == false`) and reject any stray `\r` or `\0` inside the line.
pub(crate) fn strip_http_line_ending(line: &[u8], require_crlf: bool) -> Option<&[u8]> {
    let body = if let Some(b) = line.strip_suffix(b"\r\n") {
        b
    } else if !require_crlf {
        line.strip_suffix(b"\n")?
    } else {
        return None;
    };
    if body.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    Some(body)
}

/// RFC 9110 Section 5.6.2 HTTP token (`1*tchar`) check.
pub(crate) fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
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
        })
}

/// Parse strictly non-empty unsigned decimal ASCII digits (`0..=9` only, rejecting `+`, `-`, spaces).
pub(crate) fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parse strictly non-empty unsigned hex ASCII digits (`0-9a-fA-F` only, max 16 digits, rejecting `+`, `-`, `0x`).
pub(crate) fn parse_ascii_hex_usize(s: &str) -> Option<usize> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(s, 16).ok()
}

const DNS_QTYPE_A: u16 = 1;
const DNS_QTYPE_AAAA: u16 = 28;
const DNS_PER_SERVER_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_DUAL_STACK_GRACE: Duration = Duration::from_millis(150);
const DNS_IPV4_WAIT_AFTER_AAAA: Duration = Duration::from_millis(750);
const MAX_RESOLV_CONF_SERVERS: usize = 4;
const MAX_MISMATCHED_UDP_PKTS: usize = 8;

/// DNS address-family selection strategy for server egress & post-DNS ACL resolution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DomainStrategy {
    #[default]
    Default,
    Ipv4Only,
    PreferIpv4,
    PreferIpv6,
    Ipv6Only,
}

impl DomainStrategy {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "default" | "as_is" => Ok(Self::Default),
            "ipv4_only" => Ok(Self::Ipv4Only),
            "prefer_ipv4" => Ok(Self::PreferIpv4),
            "prefer_ipv6" => Ok(Self::PreferIpv6),
            "ipv6_only" => Ok(Self::Ipv6Only),
            other => anyhow::bail!(
                "invalid domain_strategy '{other}': expected ipv4_only, prefer_ipv4, prefer_ipv6, ipv6_only, or as_is"
            ),
        }
    }

    pub fn filter_and_order(&self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for sa in addrs {
            match sa {
                SocketAddr::V4(_) => {
                    if !v4.contains(&sa) {
                        v4.push(sa);
                    }
                }
                SocketAddr::V6(_) => {
                    if !v6.contains(&sa) {
                        v6.push(sa);
                    }
                }
            }
        }
        match self {
            Self::Ipv4Only => v4,
            Self::Ipv6Only => v6,
            Self::PreferIpv6 => {
                v6.extend(v4);
                v6
            }
            Self::Default | Self::PreferIpv4 => {
                v4.extend(v6);
                v4
            }
        }
    }
}

/// Optional custom DNS resolver settings for `vless`, `reality`, and `finiteproto` servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsResolveConfig {
    /// Custom UDP DNS servers tried before `/etc/resolv.conf` (e.g. `127.0.0.1:3553` for FIRC
    /// or `127.0.0.1:<ndnproxy_port>` for an NDMS policy / Hydra Route Neo).
    pub servers: Vec<SocketAddr>,
    pub strategy: DomainStrategy,
    /// When `true`, local LAN hostnames and KeenDNS domains skip `servers` and use system DNS.
    pub bypass_local_for_custom: bool,
}

/// Target resolution & port-53 / SNI forwarding options shared across native servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetResolveOptions {
    pub dns: DnsResolveConfig,
    /// When set, TCP/UDP connections targeting port 53 are redirected directly to this DNS proxy
    /// socket address (bypassing destination ACL for the redirected address, matching `c-core/xhttpd`).
    pub dns_forward_port53: Option<SocketAddr>,
    /// When `true`, sniff TLS SNI / HTTP Host from initial TCP uplink bytes when the client
    /// targeted an IP literal so custom DNS / FIRC / policy / SOCKS rules can route by domain.
    pub sniff_override: bool,
}

/// Bounded wait for the first uplink payload chunk on IP-literal TCP connections so
/// TLS SNI / HTTP Host can be sniffed before resolving & dialing (parity with `c-core/xhttpd`).
pub const SNIFF_DEFER_TIMEOUT: Duration = Duration::from_millis(250);

/// Returns `true` when dialing an IP-literal TCP destination should briefly wait for
/// the first uplink payload chunk to sniff TLS SNI / HTTP Host.
pub fn should_defer_dial_for_sniff(target: &TargetAddr, opts: &TargetResolveOptions) -> bool {
    if !opts.sniff_override {
        return false;
    }
    let TargetAddr::Ip(sa) = target else {
        return false;
    };
    if crate::acl::is_private_lan_ip(sa.ip()) {
        return false;
    }
    let is_fakeip = match sa.ip() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            (a == 198 && (b == 18 || b == 19)) || (a == 10 && b == 255)
        }
        IpAddr::V6(_) => false,
    };
    is_fakeip || matches!(sa.port(), 443 | 8443 | 80 | 8080)
}

/// Returns `true` for single-label local hostnames, `.local`/`.lan`/`.home`/`.arpa` domains,
/// and Keenetic / Netcraze KeenDNS domains (`.keenetic.*`, `.mykeenetic.*`, `.crazedns.*`,
/// `.netcraze.*` — matching `c-core/xhttpd/sniff_and_dial.c` and Go `IsKeenDNSHost`).
pub fn is_local_or_keendns_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        return true;
    }
    let unbracketed = clean
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(clean);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !clean.contains('.') {
        return true;
    }
    let lower = clean.to_ascii_lowercase();
    for suffix in [".local", ".lan", ".home", ".arpa", ".localdomain"] {
        if lower.ends_with(suffix) {
            return true;
        }
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() >= 3 {
        let tld = labels[labels.len() - 1];
        let sld = labels[labels.len() - 2];
        let sub = labels[labels.len() - 3];
        if !sub.is_empty()
            && !tld.is_empty()
            && matches!(sld, "keenetic" | "mykeenetic" | "crazedns" | "netcraze")
        {
            return true;
        }
    }
    false
}

fn is_valid_sniffed_domain(raw: &str) -> bool {
    let clean = raw.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') {
        return false;
    }
    if clean.parse::<IpAddr>().is_ok() {
        return false;
    }
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

/// Pure-Rust bounds-checked TLS ClientHello SNI extractor (supports ClientHello split
/// across multiple TLS handshake records, matching `c-core/xhttpd/sniff_and_dial.c`).
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let first_rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let reassembled: Vec<u8>;
    let rec: &[u8] = if 5 + first_rec_len >= data.len() {
        data.get(5..5 + first_rec_len.min(data.len().saturating_sub(5)))?
    } else {
        // Reassemble consecutive TLS Handshake records (type 0x16) up to 4096 bytes.
        let mut buf = Vec::with_capacity(data.len().min(4096));
        let mut off = 0usize;
        while off + 5 <= data.len()
            && data[off] == 0x16
            && data[off + 1] == 0x03
            && buf.len() < 4096
        {
            let rlen = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
            let avail = data.len().saturating_sub(off + 5);
            let take = rlen.min(avail).min(4096 - buf.len());
            buf.extend_from_slice(&data[off + 5..off + 5 + take]);
            if rlen > avail {
                break;
            }
            off += 5 + rlen;
        }
        reassembled = buf;
        &reassembled
    };
    if rec.len() < 4 || rec[0] != 0x01 {
        return None;
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | (rec[3] as usize);
    let body = rec.get(4..4 + hs_len.min(rec.len().saturating_sub(4)))?;
    // client_version (2) + random (32) + session_id_len (1)
    let mut pos = 34usize;
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;
    let exts_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?.min(body.len());
    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            let list_end = (pos + 2 + list_len).min(pos + elen);
            let mut ep = pos + 2;
            while ep + 3 <= list_end {
                let name_type = body[ep];
                let name_len = u16::from_be_bytes([body[ep + 1], body[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0x00
                    && let Ok(sni) = std::str::from_utf8(&body[ep..ep + name_len])
                {
                    let trimmed = sni.trim().trim_end_matches('.');
                    if is_valid_sniffed_domain(trimmed) {
                        return Some(trimmed.to_ascii_lowercase());
                    }
                }
                ep += name_len;
            }
        }
        pos += elen;
    }
    None
}

/// Pure-Rust HTTP/1.x `Host:` header sniffer for cleartext HTTP connections.
/// Inspects raw bytes up to the blank header terminator line so binary POST/PUT bodies
/// inside the first 4 KiB never break UTF-8 decoding.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let head = &data[..data.len().min(4096)];
    let first_line_end = head.iter().position(|&b| b == b'\n')?;
    let first_line = std::str::from_utf8(&head[..first_line_end])
        .ok()?
        .trim_end_matches('\r');
    let method = first_line.split_whitespace().next()?;
    if !matches!(
        method,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH" | "CONNECT"
    ) {
        return None;
    }
    for raw_line in head[first_line_end + 1..].split(|&b| b == b'\n') {
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed.is_empty() {
            break;
        }
        let Some(colon) = trimmed.iter().position(|&b| b == b':') else {
            continue;
        };
        let key = &trimmed[..colon];
        if key.trim_ascii().eq_ignore_ascii_case(b"host") {
            let Ok(v) = std::str::from_utf8(&trimmed[colon + 1..]) else {
                return None;
            };
            let mut val = v.trim();
            if val.starts_with('[') {
                return None; // IPv6 literal
            }
            if let Some((h, _)) = val.rsplit_once(':') {
                val = h;
            }
            let clean = val.trim().trim_end_matches('.');
            if is_valid_sniffed_domain(clean) {
                return Some(clean.to_ascii_lowercase());
            }
            return None;
        }
    }
    None
}

static FALLBACK_DNS_TXID: AtomicU16 = AtomicU16::new(0x5A3C);

fn next_dns_txid() -> u16 {
    let mut b = [0u8; 2];
    if getrandom::getrandom(&mut b).is_ok() {
        u16::from_be_bytes(b)
    } else {
        FALLBACK_DNS_TXID.fetch_add(1, Ordering::Relaxed)
    }
}

fn parse_resolv_conf_servers(content: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let ip_clean = ip_str
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("");
        if let Ok(ip) = ip_clean.parse::<IpAddr>() {
            let sa = SocketAddr::new(ip, 53);
            if !out.contains(&sa) {
                out.push(sa);
                if out.len() >= MAX_RESOLV_CONF_SERVERS {
                    break;
                }
            }
        }
    }
    out
}

fn read_resolv_conf_servers() -> Vec<SocketAddr> {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(content) => parse_resolv_conf_servers(&content),
        Err(_) => Vec::new(),
    }
}

fn build_udp_dns_query(txid: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(pkt)
}

fn skip_wire_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() || jumps > 128 {
            return None;
        }
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + (b as usize))?;
        jumps += 1;
    }
}

/// Validates RFC 5452 response header and question-section match against our outgoing query.
fn response_matches_query(resp: &[u8], query: &[u8]) -> bool {
    if resp.len() < 12 || query.len() < 17 {
        return false;
    }
    // TXID must match, QR must be 1 (response), OPCODE must be 0 (standard query).
    if resp[0..2] != query[0..2] || (resp[2] & 0x80) == 0 || (resp[2] & 0x78) != 0 {
        return false;
    }
    let rcode = resp[3] & 0x0F;
    // For NOERROR (0) and NXDOMAIN (3), require an exact RFC 5452 QDCOUNT=1 Question echo
    // (ASCII case-insensitive on QNAME label bytes, exact on label lengths, NUL, QTYPE, QCLASS).
    if rcode == 0 || rcode == 3 {
        let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
        if qdcount != 1 {
            return false;
        }
        let q_question = &query[12..];
        let Some(r_question) = resp.get(12..12 + q_question.len()) else {
            return false;
        };
        let qname_end = q_question.len() - 4;
        let mut pos = 0usize;
        while pos < qname_end {
            let len = q_question[pos];
            if r_question[pos] != len {
                return false;
            }
            if len == 0 {
                if pos + 1 != qname_end {
                    return false;
                }
                break;
            }
            let next = pos + 1 + (len as usize);
            if next >= qname_end {
                return false;
            }
            if !r_question[pos + 1..next].eq_ignore_ascii_case(&q_question[pos + 1..next]) {
                return false;
            }
            pos = next;
        }
        if r_question[qname_end..] != q_question[qname_end..] {
            return false;
        }
    }
    true
}

fn parse_udp_dns_ips(pkt: &[u8], expected_qtype: u16) -> (u8, Vec<IpAddr>) {
    let mut ips = Vec::new();
    // Require valid header, QR=1, OPCODE=0, and TC=0 (reject truncated UDP responses so
    // callers fail over or use TCP/lookup_host instead of trusting partial RRsets).
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 || (pkt[2] & 0x78) != 0 || (pkt[2] & 0x02) != 0 {
        return (2, ips);
    }
    let rcode = pkt[3] & 0x0F;
    if rcode != 0 {
        return (rcode, ips);
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 {
        return (2, ips);
    }
    let mut pos = 12usize;
    let Some(next) = skip_wire_dns_name(pkt, pos) else {
        return (2, ips);
    };
    if next + 4 > pkt.len() {
        return (2, ips);
    }
    let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
    let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
    if qtype != expected_qtype || qclass != 1 {
        return (2, ips);
    }
    pos = next + 4;

    for _ in 0..ancount {
        let Some(next) = skip_wire_dns_name(pkt, pos) else {
            return (2, Vec::new());
        };
        pos = next;
        if pos + 10 > pkt.len() {
            return (2, Vec::new());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return (2, Vec::new());
        }
        if rclass == 1 && rtype == expected_qtype {
            if rtype == DNS_QTYPE_A {
                if rdlen != 4 {
                    return (2, Vec::new());
                }
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == DNS_QTYPE_AAAA {
                if rdlen != 16 {
                    return (2, Vec::new());
                }
                let mut octs = [0u8; 16];
                octs.copy_from_slice(&pkt[pos..pos + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octs));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }
    (rcode, ips)
}

async fn query_single_udp_dns(
    ns: SocketAddr,
    host: &str,
    qtype: u16,
    per_try: Duration,
) -> io::Result<(u8, Vec<IpAddr>)> {
    let txid = next_dns_txid();
    let query = build_udp_dns_query(txid, host, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS name"))?;
    let bind_addr: SocketAddr = if ns.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(ns).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 1500];
    let deadline = TokioInstant::now() + per_try;
    let mut skipped = 0usize;
    loop {
        let n = timeout_at(deadline, sock.recv(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP DNS query timeout"))??;
        if response_matches_query(&buf[..n], &query) {
            return Ok(parse_udp_dns_ips(&buf[..n], qtype));
        }
        skipped += 1;
        if skipped >= MAX_MISMATCHED_UDP_PKTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many mismatched UDP DNS packets",
            ));
        }
    }
}

async fn resolve_host_addrs_from_servers_with_strategy(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    strategy: DomainStrategy,
    deadline: TokioInstant,
) -> (Vec<SocketAddr>, bool, bool) {
    let mut v6_fallback: Vec<SocketAddr> = Vec::new();
    for &ns in servers {
        let now = TokioInstant::now();
        if now >= deadline {
            break;
        }
        let per_try = (deadline - now).min(DNS_PER_SERVER_TIMEOUT);

        match strategy {
            DomainStrategy::Ipv4Only => {
                let res_a = query_single_udp_dns(ns, host, DNS_QTYPE_A, per_try).await;
                match res_a {
                    Ok((0, ips)) if !ips.is_empty() => {
                        let out = ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect();
                        return (out, false, false);
                    }
                    Ok((3, _)) => return (Vec::new(), false, true),
                    _ => continue,
                }
            }
            DomainStrategy::Ipv6Only => {
                let res_aaaa = query_single_udp_dns(ns, host, DNS_QTYPE_AAAA, per_try).await;
                match res_aaaa {
                    Ok((0, ips)) if !ips.is_empty() => {
                        let out = ips
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect();
                        return (out, false, false);
                    }
                    Ok((3, _)) => return (Vec::new(), false, true),
                    _ => continue,
                }
            }
            DomainStrategy::Default | DomainStrategy::PreferIpv4 | DomainStrategy::PreferIpv6 => {}
        }

        let aaaa_grace = per_try.min(DNS_DUAL_STACK_GRACE);
        let ipv4_grace = per_try.min(DNS_IPV4_WAIT_AFTER_AAAA);

        let fut_a = query_single_udp_dns(ns, host, DNS_QTYPE_A, per_try);
        let fut_aaaa = query_single_udp_dns(ns, host, DNS_QTYPE_AAAA, per_try);
        tokio::pin!(fut_a);
        tokio::pin!(fut_aaaa);

        let (res_a, res_aaaa) = tokio::select! {
            a = &mut fut_a => {
                let aaaa = if matches!(a, Ok((3, _))) {
                    // RFC 8020: NXDOMAIN on A applies to the owner name; avoid stalling 2s on
                    // Keenetic routers that silently drop AAAA queries.
                    Ok((3, Vec::new()))
                } else if a.as_ref().is_ok_and(|(_, v)| !v.is_empty()) {
                    timeout(aaaa_grace, &mut fut_aaaa)
                        .await
                        .unwrap_or(Ok((0, Vec::new())))
                } else {
                    fut_aaaa.await
                };
                (a, aaaa)
            }
            aaaa = &mut fut_aaaa => {
                // Keep waiting longer for A even if AAAA arrived first (e.g. cached locally),
                // so IPv4-only Keenetic routers do not get stuck with IPv6-only results.
                let a = if aaaa.as_ref().is_ok_and(|(_, v)| !v.is_empty()) {
                    let wait = if strategy == DomainStrategy::PreferIpv6 {
                        aaaa_grace
                    } else {
                        ipv4_grace
                    };
                    timeout(wait, &mut fut_a).await.unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UDP DNS A grace timeout",
                        ))
                    })
                } else {
                    fut_a.await
                };
                (a, aaaa)
            }
        };

        let a_failed = !matches!(res_a, Ok((0, _)) | Ok((3, _)));
        let mut out = Vec::new();
        let mut saw_nxdomain = false;
        if let Ok((rc, ips)) = res_a {
            if rc == 3 {
                saw_nxdomain = true;
            }
            for ip in ips {
                let sa = SocketAddr::new(ip, port);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        if let Ok((rc, ips)) = res_aaaa {
            if rc == 3 {
                saw_nxdomain = true;
            }
            for ip in ips {
                let sa = SocketAddr::new(ip, port);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        if !out.is_empty() {
            // If A failed (e.g. TC=1 truncated or SERVFAIL) while AAAA returned IPv6-only,
            // retain the IPv6 answers as fallback and keep trying remaining servers / TCP fallback
            // so IPv4-only routers still recover IPv4 records.
            if strategy != DomainStrategy::PreferIpv6
                && a_failed
                && !out.iter().any(|sa| sa.is_ipv4())
            {
                if v6_fallback.is_empty() {
                    v6_fallback = out;
                }
                continue;
            }
            return (strategy.filter_and_order(out), false, false);
        }
        if saw_nxdomain && !a_failed {
            return (Vec::new(), false, true);
        }
    }
    if !v6_fallback.is_empty() {
        return (strategy.filter_and_order(v6_fallback), true, false);
    }
    (Vec::new(), false, false)
}

#[cfg(test)]
async fn resolve_host_addrs_from_servers_ex(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    deadline: TokioInstant,
) -> (Vec<SocketAddr>, bool) {
    let (addrs, degraded, _) = resolve_host_addrs_from_servers_with_strategy(
        host,
        port,
        servers,
        DomainStrategy::Default,
        deadline,
    )
    .await;
    (addrs, degraded)
}

#[cfg(test)]
pub(crate) async fn resolve_host_addrs_from_servers(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    deadline: TokioInstant,
) -> Vec<SocketAddr> {
    resolve_host_addrs_from_servers_ex(host, port, servers, deadline)
        .await
        .0
}

async fn resolve_host_addrs_dns(
    clean: String,
    port: u16,
    cfg: DnsResolveConfig,
    deadline: TokioInstant,
) -> io::Result<Vec<SocketAddr>> {
    let use_custom = !cfg.servers.is_empty()
        && !(cfg.bypass_local_for_custom && is_local_or_keendns_host(&clean));
    let mut degraded_v6_fallback = Vec::new();

    if use_custom && TokioInstant::now() < deadline {
        let (udp_addrs, ipv6_only_degraded, auth_nxdomain) =
            resolve_host_addrs_from_servers_with_strategy(
                &clean,
                port,
                &cfg.servers,
                cfg.strategy,
                deadline,
            )
            .await;
        if !udp_addrs.is_empty() {
            if !ipv6_only_degraded {
                return Ok(udp_addrs);
            }
            degraded_v6_fallback = udp_addrs;
        } else if auth_nxdomain {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS NXDOMAIN from custom resolver",
            ));
        }
    }

    let mut sys_servers = read_resolv_conf_servers();
    if use_custom {
        sys_servers.retain(|s| !cfg.servers.contains(s));
    }
    if !sys_servers.is_empty() && TokioInstant::now() < deadline {
        let (udp_addrs, ipv6_only_degraded, auth_nxdomain) =
            resolve_host_addrs_from_servers_with_strategy(
                &clean,
                port,
                &sys_servers,
                cfg.strategy,
                deadline,
            )
            .await;
        if !udp_addrs.is_empty() {
            if !ipv6_only_degraded {
                return Ok(udp_addrs);
            }
            if degraded_v6_fallback.is_empty() {
                degraded_v6_fallback = udp_addrs;
            }
        } else if auth_nxdomain && degraded_v6_fallback.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no DNS records found",
            ));
        }
    }

    let lookup_res = timeout_at(deadline, tokio::net::lookup_host((clean.as_str(), port))).await;
    match lookup_res {
        Ok(Ok(iter)) => {
            let addrs = cfg.strategy.filter_and_order(iter.collect());
            if !addrs.is_empty() {
                return Ok(addrs);
            }
            if !degraded_v6_fallback.is_empty() {
                return Ok(degraded_v6_fallback);
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no DNS records found",
            ))
        }
        Ok(Err(e)) => {
            if !degraded_v6_fallback.is_empty() {
                return Ok(degraded_v6_fallback);
            }
            Err(e)
        }
        Err(_) => {
            if !degraded_v6_fallback.is_empty() {
                return Ok(degraded_v6_fallback);
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS resolve timeout",
            ))
        }
    }
}

/// Resolves `host:port` using custom DNS servers (if configured), then pure-Rust UDP
/// `/etc/resolv.conf` queries, and finally `tokio::net::lookup_host`, applying `cfg.strategy`.
pub async fn resolve_host_addrs_with_config(
    host: &str,
    port: u16,
    cfg: &DnsResolveConfig,
    deadline: TokioInstant,
) -> io::Result<Vec<SocketAddr>> {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid destination host",
        ));
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if clean.eq_ignore_ascii_case("localhost") {
        let addrs = cfg.strategy.filter_and_order(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]);
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no matching address family for localhost",
            ));
        }
        return Ok(addrs);
    }

    Box::pin(resolve_host_addrs_dns(
        clean.to_string(),
        port,
        cfg.clone(),
        deadline,
    ))
    .await
}

/// Resolves `host:port` using a pure-Rust UDP `/etc/resolv.conf` A-first query before
/// falling back to `tokio::net::lookup_host`.
///
/// Static musl builds on Keenetic routers hit `EAI_AGAIN` from libc `getaddrinfo`
/// whenever `/etc/resolv.conf` specifies `options timeout:1 attempts:1` and `AAAA`
/// times out; querying UDP directly avoids that stall while keeping OS fallback for
/// `/etc/hosts`, Windows, and custom NSS setups.
///
/// The DNS network future is heap-boxed (`Box::pin`) so caller connection futures
/// (`FpServer`, `VlessXhttpServer`, `RealityVlessServer`) stay compact on 128 MiB routers.
#[cfg(test)]
pub(crate) async fn resolve_host_addrs(
    host: &str,
    port: u16,
    deadline: TokioInstant,
) -> io::Result<Vec<SocketAddr>> {
    resolve_host_addrs_with_config(host, port, &DnsResolveConfig::default(), deadline).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_response(
        req: &[u8],
        rcode: u8,
        a_ips: &[Ipv4Addr],
        aaaa_ips: &[Ipv6Addr],
    ) -> Vec<u8> {
        let mut resp = Vec::with_capacity(128);
        resp.extend_from_slice(&req[0..2]); // TXID
        resp.push(0x81); // QR=1, RD=1
        resp.push(0x80 | (rcode & 0x0F)); // RA=1, rcode
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        let ancount = (a_ips.len() + aaaa_ips.len()) as u16;
        resp.extend_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Echo question section
        let q_end = skip_wire_dns_name(req, 12).unwrap() + 4;
        resp.extend_from_slice(&req[12..q_end]);
        for ip in a_ips {
            resp.extend_from_slice(&[0xC0, 0x0C]); // compression pointer to QNAME
            resp.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip.octets());
        }
        for ip in aaaa_ips {
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&DNS_QTYPE_AAAA.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&ip.octets());
        }
        resp
    }

    #[test]
    fn parse_resolv_conf_handles_keenetic_format_and_comments() {
        let content = "\
# generated by ndm
nameserver 127.0.0.1
nameserver 127.0.0.1 # duplicate ignored
; nameserver 8.8.8.8
nameserver 192.168.1.1 ; inline comment
options timeout:1 attempts:1 rotate
nameserver not-an-ip
nameserver ::1
";
        let got = parse_resolv_conf_servers(content);
        assert_eq!(
            got,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 53),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53),
            ]
        );
    }

    #[tokio::test]
    async fn udp_resolver_returns_ipv4_when_aaaa_times_out() {
        // Reproduces Keenetic's exact DNS quirk: A replies fast, AAAA is silently dropped.
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                if n < 16 {
                    continue;
                }
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_A {
                    let resp =
                        build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(93, 184, 216, 34)], &[]);
                    let _ = srv.send_to(&resp, peer).await;
                }
                // Intentionally drop AAAA query to simulate Keenetic AAAA timeout
            }
        });

        let start = Instant::now();
        let addrs = resolve_host_addrs_from_servers(
            "example.com",
            443,
            &[ns_addr],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        let elapsed = start.elapsed();
        srv_task.abort();

        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "should return quickly after AAAA grace window, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn udp_resolver_collects_dual_stack_ipv4_first_and_ignores_wrong_txid() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                // Send a mismatched-TXID decoy packet first; client must ignore it.
                let mut bogus =
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(127, 0, 0, 1)], &[]);
                bogus[0] ^= 0xFF;
                let _ = srv.send_to(&bogus, peer).await;

                let resp = if qtype == DNS_QTYPE_A {
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(104, 18, 26, 120)], &[])
                } else {
                    build_dns_response(
                        &buf[..n],
                        0,
                        &[],
                        &["2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()],
                    )
                };
                let _ = srv.send_to(&resp, peer).await;
            }
        });

        let addrs = resolve_host_addrs_from_servers(
            "example.com",
            443,
            &[ns_addr],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        srv_task.abort();

        assert_eq!(addrs.len(), 2);
        assert!(addrs[0].is_ipv4());
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(104, 18, 26, 120)), 443)
        );
        assert!(addrs[1].is_ipv6());
    }

    #[tokio::test]
    async fn resolve_host_addrs_handles_literals_and_localhost() {
        let deadline = TokioInstant::now() + Duration::from_secs(2);
        let ip_res = resolve_host_addrs("1.2.3.4", 80, deadline).await.unwrap();
        assert_eq!(
            ip_res,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 80)]
        );
        let loc_res = resolve_host_addrs("localhost", 8080, deadline)
            .await
            .unwrap();
        assert!(loc_res.iter().all(|sa| sa.ip().is_loopback()));
    }

    #[test]
    fn parse_udp_dns_ips_rejects_truncated_tc_and_handles_cname_chain() {
        let query = build_udp_dns_query(0x1234, "www.example.com", DNS_QTYPE_A).unwrap();
        // 1. Truncated (TC=1) response carrying a partial A record must be rejected.
        let mut tc_resp = build_dns_response(&query, 0, &[Ipv4Addr::new(93, 184, 216, 34)], &[]);
        tc_resp[2] |= 0x02; // set TC bit
        let (rc, ips) = parse_udp_dns_ips(&tc_resp, DNS_QTYPE_A);
        assert_eq!(rc, 2);
        assert!(ips.is_empty());

        // 2. CNAME followed by A record must extract the A record cleanly.
        let mut cname_resp = Vec::new();
        cname_resp.extend_from_slice(&query[0..2]);
        cname_resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        cname_resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        cname_resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2 (CNAME + A)
        cname_resp.extend_from_slice(&0u16.to_be_bytes());
        cname_resp.extend_from_slice(&0u16.to_be_bytes());
        cname_resp.extend_from_slice(&query[12..]);
        // RR 1: CNAME -> target.example.com
        let cname_rdata = b"\x06target\x07example\x03com\x00";
        cname_resp.extend_from_slice(&[0xC0, 0x0C]);
        cname_resp.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        cname_resp.extend_from_slice(&1u16.to_be_bytes());
        cname_resp.extend_from_slice(&60u32.to_be_bytes());
        cname_resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        cname_resp.extend_from_slice(cname_rdata);
        // RR 2: A -> 93.184.216.34
        cname_resp.extend_from_slice(&[0xC0, 0x0C]);
        cname_resp.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        cname_resp.extend_from_slice(&1u16.to_be_bytes());
        cname_resp.extend_from_slice(&60u32.to_be_bytes());
        cname_resp.extend_from_slice(&4u16.to_be_bytes());
        cname_resp.extend_from_slice(&[93, 184, 216, 34]);
        let (rc2, ips2) = parse_udp_dns_ips(&cname_resp, DNS_QTYPE_A);
        assert_eq!(rc2, 0);
        assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[tokio::test]
    async fn udp_resolver_skips_same_txid_wrong_question_and_opcode_decoys() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);

                // Decoy 1: same TXID, wrong OPCODE (IQUERY=1)
                let mut bad_op =
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(10, 0, 0, 1)], &[]);
                bad_op[2] |= 0x08;
                let _ = srv.send_to(&bad_op, peer).await;

                // Decoy 2: same TXID, wrong QNAME ("evil.com")
                let mut wrong_q =
                    build_udp_dns_query(u16::from_be_bytes([buf[0], buf[1]]), "evil.com", qtype)
                        .unwrap();
                wrong_q[0..2].copy_from_slice(&buf[0..2]);
                let decoy_qname =
                    build_dns_response(&wrong_q, 0, &[Ipv4Addr::new(10, 0, 0, 2)], &[]);
                let _ = srv.send_to(&decoy_qname, peer).await;

                // Decoy 3: same TXID, wrong QTYPE
                let mut wrong_qt = buf[..n].to_vec();
                let other_qt = if qtype == DNS_QTYPE_A {
                    DNS_QTYPE_AAAA
                } else {
                    DNS_QTYPE_A
                };
                wrong_qt[q_end..q_end + 2].copy_from_slice(&other_qt.to_be_bytes());
                let decoy_qtype =
                    build_dns_response(&wrong_qt, 0, &[Ipv4Addr::new(10, 0, 0, 3)], &[]);
                let _ = srv.send_to(&decoy_qtype, peer).await;

                // Legitimate response (with mixed-case echoed QNAME per RFC 5452)
                if qtype == DNS_QTYPE_A {
                    let mut good =
                        build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(93, 184, 216, 34)], &[]);
                    // Uppercase the first char of "example" in echoed question to verify case-insensitive match
                    good[13] = b'E';
                    let _ = srv.send_to(&good, peer).await;
                } else {
                    let empty = build_dns_response(&buf[..n], 0, &[], &[]);
                    let _ = srv.send_to(&empty, peer).await;
                }
            }
        });

        let addrs = resolve_host_addrs_from_servers(
            "example.com",
            443,
            &[ns_addr],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        srv_task.abort();

        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
    }

    #[tokio::test]
    async fn udp_resolver_waits_for_slow_ipv4_after_fast_aaaa() {
        // Reproduces IPv4-only router where AAAA returns immediately (cached) while A takes 250 ms.
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut pending_a: Option<(Vec<u8>, SocketAddr)> = None;
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_AAAA {
                    let resp = build_dns_response(
                        &buf[..n],
                        0,
                        &[],
                        &["2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()],
                    );
                    let _ = srv.send_to(&resp, peer).await;
                } else {
                    pending_a = Some((buf[..n].to_vec(), peer));
                }
            }
            if let Some((req, peer)) = pending_a {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let resp = build_dns_response(&req, 0, &[Ipv4Addr::new(93, 184, 216, 34)], &[]);
                let _ = srv.send_to(&resp, peer).await;
            }
        });

        let addrs = resolve_host_addrs_from_servers(
            "example.com",
            443,
            &[ns_addr],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        srv_task.abort();

        assert_eq!(addrs.len(), 2);
        assert_eq!(
            addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)
        );
        assert!(addrs[1].is_ipv6());
    }

    #[tokio::test]
    async fn udp_resolver_fails_over_on_servfail_and_stops_on_nxdomain() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let ns1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ns1.local_addr().unwrap();
        let addr2 = ns2.local_addr().unwrap();
        let ns2_hits = Arc::new(AtomicUsize::new(0));
        let ns2_hits_bg = Arc::clone(&ns2_hits);

        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = ns1.recv_from(&mut buf).await else {
                    break;
                };
                // Return SERVFAIL for "failover.test", NXDOMAIN for "nx.test"
                let rcode = if buf[..n].windows(8).any(|w| w == b"failover") {
                    2
                } else {
                    3
                };
                let resp = build_dns_response(&buf[..n], rcode, &[], &[]);
                let _ = ns1.send_to(&resp, peer).await;
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = ns2.recv_from(&mut buf).await else {
                    break;
                };
                ns2_hits_bg.fetch_add(1, Ordering::SeqCst);
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                let resp = if qtype == DNS_QTYPE_A {
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(203, 0, 113, 10)], &[])
                } else {
                    build_dns_response(&buf[..n], 0, &[], &[])
                };
                let _ = ns2.send_to(&resp, peer).await;
            }
        });

        // SERVFAIL on ns1 must fail over to ns2.
        let got = resolve_host_addrs_from_servers(
            "failover.test",
            443,
            &[addr1, addr2],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        assert_eq!(
            got,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                443
            )]
        );
        let hits_after_failover = ns2_hits.load(Ordering::SeqCst);
        assert!(hits_after_failover >= 1);

        // NXDOMAIN on ns1 must stop without querying ns2 (which stays alive and would answer).
        let nx = resolve_host_addrs_from_servers(
            "nx.test",
            443,
            &[addr1, addr2],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        assert!(nx.is_empty());
        assert_eq!(
            ns2_hits.load(Ordering::SeqCst),
            hits_after_failover,
            "ns2 must not be queried after ns1 returned NXDOMAIN"
        );

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn udp_resolver_fast_returns_on_a_nxdomain_when_aaaa_dropped() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_A {
                    let resp = build_dns_response(&buf[..n], 3, &[], &[]);
                    let _ = srv.send_to(&resp, peer).await;
                }
                // Intentionally drop AAAA query to simulate Keenetic DNS proxy
            }
        });

        let start = Instant::now();
        let addrs = resolve_host_addrs_from_servers(
            "does-not-exist.invalid",
            443,
            &[ns_addr],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        let elapsed = start.elapsed();
        srv_task.abort();

        assert!(addrs.is_empty());
        assert!(
            elapsed < Duration::from_secs(1),
            "A=NXDOMAIN should not stall waiting on dropped AAAA, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn udp_resolver_fails_over_when_a_truncated_but_aaaa_succeeds() {
        let ns1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ns1.local_addr().unwrap();
        let addr2 = ns2.local_addr().unwrap();

        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = ns1.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_A {
                    // Truncated (TC=1) A response
                    let mut resp =
                        build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(198, 51, 100, 1)], &[]);
                    resp[2] |= 0x02;
                    let _ = ns1.send_to(&resp, peer).await;
                } else {
                    // Valid AAAA response
                    let resp = build_dns_response(
                        &buf[..n],
                        0,
                        &[],
                        &["2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()],
                    );
                    let _ = ns1.send_to(&resp, peer).await;
                }
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = ns2.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                let resp = if qtype == DNS_QTYPE_A {
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(198, 51, 100, 42)], &[])
                } else {
                    build_dns_response(&buf[..n], 0, &[], &[])
                };
                let _ = ns2.send_to(&resp, peer).await;
            }
        });

        let (addrs, degraded) = resolve_host_addrs_from_servers_ex(
            "large-rrset.example",
            443,
            &[addr1, addr2],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        t1.abort();
        t2.abort();

        assert!(!degraded);
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
                443
            )]
        );
    }

    #[tokio::test]
    async fn udp_resolver_fails_over_when_a_times_out_after_fast_aaaa_and_keeps_v6_fallback() {
        let ns1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ns1.local_addr().unwrap();
        let addr2 = ns2.local_addr().unwrap();

        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = ns1.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_AAAA {
                    let resp = build_dns_response(
                        &buf[..n],
                        0,
                        &[],
                        &["2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()],
                    );
                    let _ = ns1.send_to(&resp, peer).await;
                }
                // Intentionally drop A query so the 750 ms grace timeout fires.
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, peer)) = ns2.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                let resp = if qtype == DNS_QTYPE_A {
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(198, 51, 100, 77)], &[])
                } else {
                    build_dns_response(&buf[..n], 0, &[], &[])
                };
                let _ = ns2.send_to(&resp, peer).await;
            }
        });

        // With ns2 available, A grace timeout on ns1 must fail over and recover IPv4.
        let (addrs, degraded) = resolve_host_addrs_from_servers_ex(
            "grace-timeout.example",
            443,
            &[addr1, addr2],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        assert!(!degraded);
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
                443
            )]
        );

        // With only ns1, A grace timeout must return degraded IPv6 fallback so caller can try lookup_host.
        let (v6_only, degraded_only) = resolve_host_addrs_from_servers_ex(
            "grace-timeout.example",
            443,
            &[addr1],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        assert!(degraded_only);
        assert_eq!(v6_only.len(), 1);
        assert!(v6_only[0].is_ipv6());

        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn udp_resolver_fails_over_when_a_servfail_paired_with_aaaa_nxdomain() {
        let ns1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ns1.local_addr().unwrap();
        let addr2 = ns2.local_addr().unwrap();

        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = ns1.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                let rcode = if qtype == DNS_QTYPE_A { 2 } else { 3 }; // A=SERVFAIL, AAAA=NXDOMAIN
                let resp = build_dns_response(&buf[..n], rcode, &[], &[]);
                let _ = ns1.send_to(&resp, peer).await;
            }
        });
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = ns2.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                let resp = if qtype == DNS_QTYPE_A {
                    build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(203, 0, 113, 88)], &[])
                } else {
                    build_dns_response(&buf[..n], 0, &[], &[])
                };
                let _ = ns2.send_to(&resp, peer).await;
            }
        });

        let (addrs, degraded) = resolve_host_addrs_from_servers_ex(
            "split-dns.example",
            443,
            &[addr1, addr2],
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await;
        t1.abort();
        t2.abort();

        assert!(!degraded);
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
                443
            )]
        );
    }

    #[tokio::test]
    async fn custom_dns_config_honors_ipv4_only_and_returns_fakeip() {
        let ns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ns_addr = ns.local_addr().unwrap();
        let saw_aaaa = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_aaaa_bg = std::sync::Arc::clone(&saw_aaaa);

        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..4 {
                let Ok((n, peer)) = ns.recv_from(&mut buf).await else {
                    break;
                };
                let q_end = skip_wire_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[q_end], buf[q_end + 1]]);
                if qtype == DNS_QTYPE_AAAA {
                    saw_aaaa_bg.store(true, std::sync::atomic::Ordering::Relaxed);
                    let resp = build_dns_response(
                        &buf[..n],
                        0,
                        &[],
                        &[Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)],
                    );
                    let _ = ns.send_to(&resp, peer).await;
                } else {
                    let resp =
                        build_dns_response(&buf[..n], 0, &[Ipv4Addr::new(198, 18, 0, 42)], &[]);
                    let _ = ns.send_to(&resp, peer).await;
                }
            }
        });

        let cfg = DnsResolveConfig {
            servers: vec![ns_addr],
            strategy: DomainStrategy::Ipv4Only,
            bypass_local_for_custom: true,
        };
        let addrs = resolve_host_addrs_with_config(
            "youtube.com",
            443,
            &cfg,
            TokioInstant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
        srv.abort();

        assert!(!saw_aaaa.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 42)),
                443
            )]
        );
    }

    #[test]
    fn local_keendns_and_sniffers_work() {
        assert!(is_local_or_keendns_host("router"));
        assert!(is_local_or_keendns_host("nas.local"));
        assert!(is_local_or_keendns_host("box.keenetic.pro"));
        assert!(is_local_or_keendns_host("home.keenetic.ru"));
        assert!(is_local_or_keendns_host("mybox.crazedns.ru"));
        assert!(is_local_or_keendns_host("home.netcraze.club"));
        assert!(is_local_or_keendns_host("home.mykeenetic.ru."));
        assert!(!is_local_or_keendns_host("keenetic.ru"));
        assert!(!is_local_or_keendns_host("keenetic.com"));
        assert!(!is_local_or_keendns_host("netcraze.ru"));
        assert!(!is_local_or_keendns_host("keenetic.evil.com"));
        assert!(!is_local_or_keendns_host("evil-keenetic.com"));
        assert!(!is_local_or_keendns_host("youtube.com"));
        assert!(!is_local_or_keendns_host("1.1.1.1"));
        assert!(!is_local_or_keendns_host("[2606:4700::1111]"));

        // Minimal TLS ClientHello with SNI "example.org"
        let host = b"example.org";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 5) as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0u8; 32]); // random
        ch_body.push(0); // sid len
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        ch_body.extend_from_slice(&[1, 0]); // compression
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut ch = Vec::new();
        ch.push(0x01);
        let len = ch_body.len();
        ch.push(((len >> 16) & 0xff) as u8);
        ch.push(((len >> 8) & 0xff) as u8);
        ch.push((len & 0xff) as u8);
        ch.extend_from_slice(&ch_body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        rec.extend_from_slice(&ch);

        assert_eq!(sniff_tls_sni(&rec).as_deref(), Some("example.org"));
        assert_eq!(sniff_tls_sni(&rec[..10]), None);

        // ClientHello split across two TLS handshake records must still extract SNI.
        let split = ch.len() / 2;
        let mut split_recs = vec![0x16, 0x03, 0x01];
        split_recs.extend_from_slice(&(split as u16).to_be_bytes());
        split_recs.extend_from_slice(&ch[..split]);
        split_recs.extend_from_slice(&[0x16, 0x03, 0x01]);
        split_recs.extend_from_slice(&((ch.len() - split) as u16).to_be_bytes());
        split_recs.extend_from_slice(&ch[split..]);
        assert_eq!(sniff_tls_sni(&split_recs).as_deref(), Some("example.org"));

        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: API.Example.Com:8080\r\n\r\n").as_deref(),
            Some("api.example.com")
        );
        // Binary (non-UTF-8) POST body inside first 4 KiB must not break Host sniffing.
        let mut bin_post = b"POST /upload HTTP/1.1\r\nHost: upload.example.org\r\n\r\n".to_vec();
        bin_post.extend_from_slice(&[0xff, 0xfe, 0x80, 0x81, 0x00]);
        assert_eq!(
            sniff_http_host(&bin_post).as_deref(),
            Some("upload.example.org")
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n"),
            None
        );

        let opts = TargetResolveOptions {
            sniff_override: true,
            ..Default::default()
        };
        assert!(should_defer_dial_for_sniff(
            &TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)),
            &opts
        ));
        assert!(should_defer_dial_for_sniff(
            &TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)),
                9999
            )),
            &opts
        ));
        assert!(!should_defer_dial_for_sniff(
            &TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                443
            )),
            &opts
        ));
        assert!(!should_defer_dial_for_sniff(
            &TargetAddr::Domain("example.com".into(), 443),
            &opts
        ));
    }
}
