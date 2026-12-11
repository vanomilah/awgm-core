use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use awgm_proto::{Outbound, TargetAddr};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant as TokioInstant, MissedTickBehavior, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::acl::{DestinationAcl, is_firc_fake_ip};
use crate::guard::{ClientLease, ClientSpec, ConnKind, ServerClientGuard, parse_client_ip};
use crate::util::{
    DomainStrategy, IdleTracker, TargetResolveOptions, cancel_or_timeout, is_http_token,
    link_cancellation, parse_ascii_hex_usize, parse_ascii_u64, read_bounded_line,
    resolve_host_addrs_with_config, sniff_http_host, sniff_tls_sni, strip_http_line_ending,
    wait_idle_expired, write_all_vectored,
};

pub const VLESS_CMD_TCP: u8 = 0x01;
pub const VLESS_CMD_UDP: u8 = 0x02;
pub const VLESS_CMD_MUX: u8 = 0x03;
pub const VLESS_ADDR_IPV4: u8 = 0x01;
pub const VLESS_ADDR_DOMAIN: u8 = 0x02;
pub const VLESS_ADDR_IPV6: u8 = 0x03;

const MAX_REQUEST_LINE_BYTES: usize = 4096;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_HEADER_COUNT: usize = 64;
const MAX_CHUNK_LINE_BYTES: usize = 128;
const MAX_SINGLE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const MAX_TRAILER_LINES: usize = 32;
const MAX_TRAILER_BYTES: usize = 4096;
const MAX_PACKET_UP_BODY_BYTES: usize = 256 * 1024;
const CHUNK_MEM_OVERHEAD: usize = 64;
const MAX_SESSION_BUFFER_BYTES: usize = 2 * (MAX_PACKET_UP_BODY_BYTES + CHUNK_MEM_OVERHEAD);
const MAX_PREAUTH_SESSION_BYTES: usize = 8 * 1024;
#[cfg(target_pointer_width = "32")]
const MAX_TOTAL_SESSION_BUFFER_BYTES: usize = 8 * 1024 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const MAX_TOTAL_SESSION_BUFFER_BYTES: usize = 16 * 1024 * 1024;
/// Global cap for out-of-order (`seq > next_seq`) uploads across all sessions, always reserving
/// half of `MAX_TOTAL_SESSION_BUFFER_BYTES` exclusively for in-order delivery (`seq == next_seq` / `seq == 0`).
const MAX_TOTAL_OOO_BUFFER_BYTES: usize = MAX_TOTAL_SESSION_BUFFER_BYTES / 2;
const MAX_SID_BYTES: usize = 128;
const MAX_CONCURRENT_CONNS: usize = 1024;
const MAX_PREAUTH_HANDLERS: usize = 128;
const MAX_AUTH_UPLINK_BODIES: usize = 32;
const MAX_PREAUTH_SESSIONS: usize = 64;
const MAX_PREAUTH_POST_ONLY_SESSIONS: usize = 32;
const MAX_AUTH_SESSIONS: usize = 256;
const MAX_PENDING_SEQS: usize = 64;
const MAX_PREAUTH_PENDING_SEQS: usize = 4;
const MAX_SEQ_WINDOW: u64 = 128;
const MAX_UDP_ACC_BYTES: usize = 128 * 1024;
const MAX_CONSECUTIVE_EMPTY_UDP_FRAMES: usize = 16;
const MAX_RESOLVED_PER_FAMILY: usize = 4;

const PREAUTH_POST_ONLY_TIMEOUT: Duration = Duration::from_secs(5);
const PREAUTH_GET_TIMEOUT: Duration = Duration::from_secs(12);
const SESSION_PRUNE_INTERVAL: Duration = Duration::from_secs(5);
const IO_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const PER_TARGET_DIAL_CAP: Duration = Duration::from_secs(5);
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_HALF_CLOSE_GRACE: Duration = Duration::from_secs(4);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const RELAY_CHUNK_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessClientSpec {
    pub uuid: Uuid,
    pub max_ips: u32,
}

impl VlessClientSpec {
    pub fn canonical_id(&self) -> String {
        self.uuid.hyphenated().to_string()
    }
}

#[derive(Debug, Clone)]
pub struct VlessXhttpConfig {
    /// Accepted URL path prefixes (normalized with leading and trailing `/`, e.g. `"/xhttp/"`).
    pub path_prefixes: Vec<String>,
    pub clients: Vec<VlessClientSpec>,
    pub acl: DestinationAcl,
    /// Trusted local/reverse proxy peer IPs allowed to supply `X-Forwarded-For` (and `CF-Connecting-IP` if opted in).
    pub trusted_proxies: Vec<IpAddr>,
    /// Explicitly opt in to honoring `CF-Connecting-IP` from `trusted_proxies` (default `false`, fail-closed).
    pub trust_cf_connecting_ip: bool,
    /// Skip local DNS resolution for domain targets when `acl.allow_private == false`
    /// (only set `true` when dialing through a remote proxy outbound that resolves DNS remotely).
    pub skip_dns_acl: bool,
    /// Custom DNS resolver, port-53 forwarding, and optional SNI/Host sniffing policy.
    pub resolve_opts: TargetResolveOptions,
}

impl Default for VlessXhttpConfig {
    fn default() -> Self {
        Self {
            path_prefixes: vec!["/xhttp/".to_string()],
            clients: Vec::new(),
            acl: DestinationAcl::default(),
            trusted_proxies: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVlessRequest {
    pub client_uuid: Uuid,
    pub command: u8,
    pub target: TargetAddr,
    pub header_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlessParseError {
    NeedMoreData,
    Unauthorized,
    InvalidHeader,
}

/// Parse a VLESS v0 request header with constant-time UUID authentication.
/// Strictly rejects non-empty addons (Vision flow) to match `c-core/xhttpd`.
pub fn parse_vless_header(
    buf: &[u8],
    clients: &[VlessClientSpec],
) -> Result<ParsedVlessRequest, VlessParseError> {
    if buf.len() < 18 {
        return Err(VlessParseError::NeedMoreData);
    }
    if buf[0] != 0x00 {
        return Err(VlessParseError::InvalidHeader);
    }
    let raw_uuid = &buf[1..17];
    let mut matched_uuid: Option<Uuid> = None;
    for c in clients {
        if bool::from(raw_uuid.ct_eq(c.uuid.as_bytes())) && matched_uuid.is_none() {
            matched_uuid = Some(c.uuid);
        }
    }
    let Some(client_uuid) = matched_uuid else {
        return Err(VlessParseError::Unauthorized);
    };

    let addons_len = buf[17] as usize;
    if addons_len != 0 {
        // Vision / flow addons are intentionally unsupported here (matches c-core/xhttpd).
        return Err(VlessParseError::InvalidHeader);
    }

    let mut pos = 18;
    if buf.len() < pos + 1 {
        return Err(VlessParseError::NeedMoreData);
    }
    let command = buf[pos];
    pos += 1;
    if command != VLESS_CMD_TCP && command != VLESS_CMD_UDP {
        return Err(VlessParseError::InvalidHeader);
    }

    if buf.len() < pos + 3 {
        return Err(VlessParseError::NeedMoreData);
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    if port == 0 {
        return Err(VlessParseError::InvalidHeader);
    }
    let atyp = buf[pos];
    pos += 1;

    let target = match atyp {
        VLESS_ADDR_IPV4 => {
            if buf.len() < pos + 4 {
                return Err(VlessParseError::NeedMoreData);
            }
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        VLESS_ADDR_DOMAIN => {
            if buf.len() < pos + 1 {
                return Err(VlessParseError::NeedMoreData);
            }
            let dlen = buf[pos] as usize;
            pos += 1;
            if dlen == 0 {
                return Err(VlessParseError::InvalidHeader);
            }
            if buf.len() < pos + dlen {
                return Err(VlessParseError::NeedMoreData);
            }
            let domain = std::str::from_utf8(&buf[pos..pos + dlen])
                .map_err(|_| VlessParseError::InvalidHeader)?;
            if domain.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(VlessParseError::InvalidHeader);
            }
            pos += dlen;
            TargetAddr::from_host_port(domain, port)
        }
        VLESS_ADDR_IPV6 => {
            if buf.len() < pos + 16 {
                return Err(VlessParseError::NeedMoreData);
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => return Err(VlessParseError::InvalidHeader),
    };

    Ok(ParsedVlessRequest {
        client_uuid,
        command,
        target,
        header_len: pos,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedVlessRequestEx {
    pub client_uuid: Uuid,
    pub command: u8,
    pub target: Option<TargetAddr>,
    pub flow: Option<String>,
    pub header_len: usize,
}

/// Parse VLESS v0 request header with configurable addons (Vision flow) and Mux.Cool (`0x03`) support.
pub(crate) fn parse_vless_header_ex(
    buf: &[u8],
    clients: &[VlessClientSpec],
    allow_vision: bool,
    allow_mux: bool,
) -> Result<ParsedVlessRequestEx, VlessParseError> {
    if buf.len() < 18 {
        return Err(VlessParseError::NeedMoreData);
    }
    if buf[0] != 0x00 {
        return Err(VlessParseError::InvalidHeader);
    }
    let raw_uuid = &buf[1..17];
    let mut matched_uuid: Option<Uuid> = None;
    for c in clients {
        if bool::from(raw_uuid.ct_eq(c.uuid.as_bytes())) && matched_uuid.is_none() {
            matched_uuid = Some(c.uuid);
        }
    }
    let Some(client_uuid) = matched_uuid else {
        return Err(VlessParseError::Unauthorized);
    };

    let addons_len = buf[17] as usize;
    let mut pos = 18;
    let flow = if addons_len == 0 {
        None
    } else {
        if !allow_vision {
            return Err(VlessParseError::InvalidHeader);
        }
        if buf.len() < pos + addons_len {
            return Err(VlessParseError::NeedMoreData);
        }
        let addons = &buf[pos..pos + addons_len];
        pos += addons_len;
        parse_vless_addons_flow(addons)?
    };

    if buf.len() < pos + 1 {
        return Err(VlessParseError::NeedMoreData);
    }
    let command = buf[pos];
    pos += 1;

    if command == VLESS_CMD_MUX {
        if !allow_mux {
            return Err(VlessParseError::InvalidHeader);
        }
        return Ok(ParsedVlessRequestEx {
            client_uuid,
            command,
            target: None,
            flow,
            header_len: pos,
        });
    }
    if command != VLESS_CMD_TCP && command != VLESS_CMD_UDP {
        return Err(VlessParseError::InvalidHeader);
    }
    if flow.is_some() && command != VLESS_CMD_TCP {
        return Err(VlessParseError::InvalidHeader);
    }

    if buf.len() < pos + 3 {
        return Err(VlessParseError::NeedMoreData);
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    if port == 0 {
        return Err(VlessParseError::InvalidHeader);
    }
    let atyp = buf[pos];
    pos += 1;

    let target = match atyp {
        VLESS_ADDR_IPV4 => {
            if buf.len() < pos + 4 {
                return Err(VlessParseError::NeedMoreData);
            }
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        VLESS_ADDR_DOMAIN => {
            if buf.len() < pos + 1 {
                return Err(VlessParseError::NeedMoreData);
            }
            let dlen = buf[pos] as usize;
            pos += 1;
            if dlen == 0 {
                return Err(VlessParseError::InvalidHeader);
            }
            if buf.len() < pos + dlen {
                return Err(VlessParseError::NeedMoreData);
            }
            let domain = std::str::from_utf8(&buf[pos..pos + dlen])
                .map_err(|_| VlessParseError::InvalidHeader)?;
            if domain.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(VlessParseError::InvalidHeader);
            }
            pos += dlen;
            TargetAddr::from_host_port(domain, port)
        }
        VLESS_ADDR_IPV6 => {
            if buf.len() < pos + 16 {
                return Err(VlessParseError::NeedMoreData);
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => return Err(VlessParseError::InvalidHeader),
    };

    Ok(ParsedVlessRequestEx {
        client_uuid,
        command,
        target: Some(target),
        flow,
        header_len: pos,
    })
}

/// Parse VLESS protobuf `Addons { string Flow = 1; bytes Seed = 2; }`, accepting empty or `"xtls-rprx-vision"`.
fn parse_vless_addons_flow(mut addons: &[u8]) -> Result<Option<String>, VlessParseError> {
    let mut flow: Option<String> = None;
    while !addons.is_empty() {
        let tag = addons[0];
        addons = &addons[1..];
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if wire_type != 2 {
            return Err(VlessParseError::InvalidHeader);
        }
        // Single- or multi-byte varint length (bounded by addons_len <= 255).
        let mut len = 0usize;
        let mut shift = 0u32;
        loop {
            if addons.is_empty() || shift > 14 {
                return Err(VlessParseError::InvalidHeader);
            }
            let b = addons[0];
            addons = &addons[1..];
            len |= ((b & 0x7f) as usize) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        if addons.len() < len {
            return Err(VlessParseError::InvalidHeader);
        }
        let val = &addons[..len];
        addons = &addons[len..];
        match field_num {
            1 => {
                let s = std::str::from_utf8(val).map_err(|_| VlessParseError::InvalidHeader)?;
                if !s.is_empty() {
                    if s != "xtls-rprx-vision" && s != "xtls-rprx-vision-udp443" {
                        return Err(VlessParseError::InvalidHeader);
                    }
                    flow = Some(s.to_string());
                }
            }
            2 => {
                // Optional Seed field ignored.
            }
            _ => return Err(VlessParseError::InvalidHeader),
        }
    }
    Ok(flow)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveAclError {
    Blocked,
    ResolveFailed,
}

/// Validate EVERY resolved address against `acl` (fail-closed if any is private/special),
/// returning up to 4 unique IPv4 + 4 unique IPv6 pinned targets ordered per `strategy`.
fn select_validated_targets_ordered(
    addrs: impl IntoIterator<Item = SocketAddr>,
    acl: DestinationAcl,
    strategy: DomainStrategy,
) -> Result<Vec<TargetAddr>, ResolveAclError> {
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for sa in addrs {
        if !acl.check_ip(sa.ip()) {
            return Err(ResolveAclError::Blocked);
        }
        match sa {
            SocketAddr::V4(_) => {
                if v4.len() < MAX_RESOLVED_PER_FAMILY && !v4.contains(&sa) {
                    v4.push(sa);
                }
            }
            SocketAddr::V6(_) => {
                if v6.len() < MAX_RESOLVED_PER_FAMILY && !v6.contains(&sa) {
                    v6.push(sa);
                }
            }
        }
    }
    let ordered: Vec<SocketAddr> = match strategy {
        DomainStrategy::Ipv4Only => v4,
        DomainStrategy::Ipv6Only => v6,
        DomainStrategy::PreferIpv6 => v6.into_iter().chain(v4).collect(),
        DomainStrategy::Default | DomainStrategy::PreferIpv4 => v4.into_iter().chain(v6).collect(),
    };
    let out: Vec<TargetAddr> = ordered.into_iter().map(TargetAddr::Ip).collect();
    if out.is_empty() {
        return Err(ResolveAclError::ResolveFailed);
    }
    Ok(out)
}

#[cfg(test)]
fn select_validated_targets(
    addrs: impl IntoIterator<Item = SocketAddr>,
    acl: DestinationAcl,
) -> Result<Vec<TargetAddr>, ResolveAclError> {
    select_validated_targets_ordered(addrs, acl, DomainStrategy::Default)
}

fn sniff_tcp_domain(initial_payload: &[u8]) -> Option<String> {
    if initial_payload.is_empty() {
        return None;
    }
    if let Some(sni) = sniff_tls_sni(initial_payload) {
        return Some(sni);
    }
    sniff_http_host(initial_payload)
}

pub(crate) async fn resolve_and_check_targets_with_options(
    target: &TargetAddr,
    initial_tcp_payload: Option<&[u8]>,
    acl: DestinationAcl,
    skip_dns_acl: bool,
    opts: &TargetResolveOptions,
) -> Result<Vec<TargetAddr>, ResolveAclError> {
    // 1. Optional port-53 forwarding directly to router/policy DNS proxy (matches c-core/xhttpd).
    if target.port() == 53
        && let Some(dns_sa) = opts.dns_forward_port53
    {
        return Ok(vec![TargetAddr::Ip(dns_sa)]);
    }

    // 2. Optional TLS SNI / HTTP Host sniffing when client dialed a non-LAN IP literal
    //    (FakeIPs 198.18.0.0/15 & 10.255.0.0/16 are NOT classified as LAN IPs and still get sniffed).
    if opts.sniff_override
        && let TargetAddr::Ip(sa) = target
        && !crate::acl::is_private_lan_ip(sa.ip())
        && let Some(payload) = initial_tcp_payload
        && !payload.is_empty()
    {
        if !acl.allow_private && !acl.check_ip(sa.ip()) {
            return Err(ResolveAclError::Blocked);
        }
        let orig_is_fakeip = matches!(sa.ip(), IpAddr::V4(v4) if is_firc_fake_ip(v4));
        if let Some(sniffed) = sniff_tcp_domain(payload) {
            if !acl.allow_private && !acl.check_host(&sniffed) {
                return Err(ResolveAclError::Blocked);
            }
            if acl.allow_private || skip_dns_acl {
                let mut out = vec![TargetAddr::Domain(sniffed, sa.port())];
                if !orig_is_fakeip {
                    out.push(target.clone());
                }
                return Ok(out);
            }
            match resolve_host_addrs_with_config(
                sniffed.as_str(),
                sa.port(),
                &opts.dns,
                TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT,
            )
            .await
            {
                Ok(resolved) => {
                    match select_validated_targets_ordered(resolved, acl, opts.dns.strategy) {
                        Ok(targets) => return Ok(targets),
                        Err(ResolveAclError::Blocked) => return Err(ResolveAclError::Blocked),
                        Err(ResolveAclError::ResolveFailed) if !orig_is_fakeip => {
                            return Ok(vec![target.clone()]);
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(_) if !orig_is_fakeip => return Ok(vec![target.clone()]),
                Err(_) => return Err(ResolveAclError::ResolveFailed),
            }
        }
    }

    if acl.allow_private {
        return Ok(vec![target.clone()]);
    }
    match target {
        TargetAddr::Ip(sa) => {
            if acl.check_ip(sa.ip()) {
                Ok(vec![target.clone()])
            } else {
                Err(ResolveAclError::Blocked)
            }
        }
        TargetAddr::Domain(host, port) => {
            if !acl.check_host(host) {
                return Err(ResolveAclError::Blocked);
            }
            if skip_dns_acl {
                return Ok(vec![target.clone()]);
            }
            let resolved = resolve_host_addrs_with_config(
                host.as_str(),
                *port,
                &opts.dns,
                TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT,
            )
            .await
            .map_err(|_| ResolveAclError::ResolveFailed)?;
            select_validated_targets_ordered(resolved, acl, opts.dns.strategy)
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn resolve_and_check_targets(
    target: &TargetAddr,
    acl: DestinationAcl,
    skip_dns_acl: bool,
) -> Result<Vec<TargetAddr>, ResolveAclError> {
    resolve_and_check_targets_with_options(
        target,
        None,
        acl,
        skip_dns_acl,
        &TargetResolveOptions::default(),
    )
    .await
}

pub(crate) async fn dial_tcp_targets(
    outbound: &dyn Outbound,
    targets: &[TargetAddr],
    deadline: TokioInstant,
    stop: &CancellationToken,
) -> Option<awgm_proto::ProxyStream> {
    for (idx, target) in targets.iter().enumerate() {
        let now = TokioInstant::now();
        if now >= deadline || stop.is_cancelled() {
            return None;
        }
        let is_last = idx + 1 == targets.len();
        let attempt_deadline = if is_last {
            deadline
        } else {
            deadline.min(now + PER_TARGET_DIAL_CAP)
        };
        let res = tokio::select! {
            biased;
            _ = stop.cancelled() => return None,
            r = timeout_at(attempt_deadline, outbound.dial_tcp(target)) => r,
        };
        if let Ok(Ok(stream)) = res {
            return Some(stream);
        }
    }
    None
}

pub(crate) async fn dial_udp_targets(
    outbound: &dyn Outbound,
    targets: &[TargetAddr],
    deadline: TokioInstant,
    stop: &CancellationToken,
) -> Option<(Box<dyn awgm_proto::PacketStream>, TargetAddr)> {
    for (idx, target) in targets.iter().enumerate() {
        let now = TokioInstant::now();
        if now >= deadline || stop.is_cancelled() {
            return None;
        }
        let is_last = idx + 1 == targets.len();
        let attempt_deadline = if is_last {
            deadline
        } else {
            deadline.min(now + PER_TARGET_DIAL_CAP)
        };
        let res = tokio::select! {
            biased;
            _ = stop.cancelled() => return None,
            r = timeout_at(attempt_deadline, outbound.dial_udp(target)) => r,
        };
        if let Ok(Ok(stream)) = res {
            return Some((stream, target.clone()));
        }
    }
    None
}

/// Ordered packet-up session state shared between HTTP GET downlink and POST `/<sid>/<seq>` uplinks.
/// Both `pending` (out-of-order) and `ready` (in-order) queues are mutated strictly under `SessionTable`'s mutex
/// so concurrent POSTs can never overtake each other and total buffered memory is bounded across both queues.
/// Monotonic `gen_id` eliminates ABA races if a session expires and a new session reuses the same `sid`.
struct PacketUpSession {
    gen_id: u64,
    created_at: Instant,
    next_seq: u64,
    buffered_bytes: usize,
    reserved_bytes: usize,
    pending: BTreeMap<u64, Vec<u8>>,
    ready: VecDeque<Vec<u8>>,
    notify: Arc<Notify>,
    downlink_attached: bool,
    authenticated: bool,
    closed: bool,
}

impl PacketUpSession {
    fn new(gen_id: u64, downlink_attached: bool) -> Self {
        Self {
            gen_id,
            created_at: Instant::now(),
            next_seq: 0,
            buffered_bytes: 0,
            reserved_bytes: 0,
            pending: BTreeMap::new(),
            ready: VecDeque::new(),
            notify: Arc::new(Notify::new()),
            downlink_attached,
            authenticated: false,
            closed: false,
        }
    }

    fn limits(&self) -> (usize, usize, u64) {
        if self.authenticated {
            (MAX_SESSION_BUFFER_BYTES, MAX_PENDING_SEQS, MAX_SEQ_WINDOW)
        } else {
            (
                MAX_PREAUTH_SESSION_BYTES,
                MAX_PREAUTH_PENDING_SEQS,
                MAX_PREAUTH_PENDING_SEQS as u64,
            )
        }
    }

    fn used_bytes(&self) -> usize {
        self.buffered_bytes.saturating_add(self.reserved_bytes)
    }

    /// Per-session byte cap for out-of-order (`seq > next_seq`) chunks, always preserving
    /// guaranteed headroom for `seq == next_seq` so out-of-order uploads can never deadlock delivery.
    fn ooo_byte_cap(&self) -> usize {
        let (max_buf, _, _) = self.limits();
        if self.authenticated {
            max_buf.saturating_sub(MAX_PACKET_UP_BODY_BYTES + CHUNK_MEM_OVERHEAD)
        } else {
            max_buf / 2
        }
    }
}

#[derive(Default)]
struct SessionTable {
    next_gen: u64,
    /// Sum of queued `buffered_bytes` across all sessions plus active in-flight `BufferReservation`s.
    total_buffered_bytes: usize,
    sessions: HashMap<String, PacketUpSession>,
}

impl SessionTable {
    fn alloc_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.next_gen
    }

    /// Centralized session removal: decrements ONLY queued `buffered_bytes` from `total_buffered_bytes`
    /// because in-flight `BufferReservation` drop guards independently own and release `reserved_bytes`.
    fn remove_session_entry(&mut self, sid: &str) -> bool {
        if let Some(mut s) = self.sessions.remove(sid) {
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(s.buffered_bytes);
            s.closed = true;
            s.notify.notify_waiters();
            return true;
        }
        false
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        let expired_keys: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                s.closed
                    || (!s.authenticated
                        && !s.downlink_attached
                        && now.duration_since(s.created_at) > PREAUTH_POST_ONLY_TIMEOUT)
                    || (!s.authenticated && now.duration_since(s.created_at) > PREAUTH_GET_TIMEOUT)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for sid in expired_keys {
            self.remove_session_entry(&sid);
        }
    }

    fn remove_if_gen(&mut self, sid: &str, expected_gen: u64) {
        if self
            .sessions
            .get(sid)
            .is_some_and(|s| s.gen_id == expected_gen)
        {
            self.remove_session_entry(sid);
        }
    }

    fn preauth_count(&self) -> usize {
        self.sessions.values().filter(|s| !s.authenticated).count()
    }

    fn post_only_preauth_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| !s.authenticated && !s.downlink_attached)
            .count()
    }

    /// Evict the oldest unauthenticated session to prevent low-rate pre-auth slot exhaustion DoS.
    /// Always prefers unattached POST-only sessions first; when `allow_evict_attached == false`,
    /// never evicts an active `GET` downlink session.
    fn evict_oldest_preauth(&mut self, allow_evict_attached: bool) -> bool {
        let victim_sid = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.authenticated && !s.downlink_attached)
            .min_by_key(|(_, s)| s.created_at)
            .map(|(k, _)| k.clone())
            .or_else(|| {
                if !allow_evict_attached {
                    return None;
                }
                self.sessions
                    .iter()
                    .filter(|(_, s)| !s.authenticated)
                    .min_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| k.clone())
            });
        if let Some(sid) = victim_sid {
            return self.remove_session_entry(&sid);
        }
        false
    }

    fn auth_count(&self) -> usize {
        self.sessions.values().filter(|s| s.authenticated).count()
    }
}

/// RAII incremental reservation of in-flight POST body bytes against both `SessionTable::total_buffered_bytes`
/// and (when targeting an existing session) `PacketUpSession::reserved_bytes`.
/// Starts with only `CHUNK_MEM_OVERHEAD` and grows incrementally via `try_grow` as actual bytes arrive,
/// avoiding false 503s on concurrent small chunked POSTs and preventing 0-byte stalled-POST global DoS.
struct BufferReservation<'a> {
    table: &'a Mutex<SessionTable>,
    session_target: Option<(String, u64)>,
    seq: u64,
    bytes: usize,
}

impl BufferReservation<'_> {
    fn try_grow(
        &mut self,
        delta: usize,
    ) -> std::result::Result<(), (u16, &'static str, &'static str)> {
        if delta == 0 {
            return Ok(());
        }
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let is_in_order = if let Some((ref sid, gen_id)) = self.session_target {
            let Some(sess) = t.sessions.get(sid) else {
                return Err((410, "Gone", "session closed"));
            };
            if sess.gen_id != gen_id || sess.closed {
                return Err((410, "Gone", "session closed"));
            }
            let in_order = self.seq == sess.next_seq;
            let effective_max = if in_order {
                sess.limits().0
            } else {
                sess.ooo_byte_cap()
            };
            if sess.used_bytes().saturating_add(delta) > effective_max {
                return Err((503, "Service Unavailable", "session buffer full"));
            }
            in_order
        } else {
            let in_order = self.seq == 0;
            let pre_cap = if in_order {
                MAX_PREAUTH_SESSION_BYTES
            } else {
                MAX_PREAUTH_SESSION_BYTES / 2
            };
            if self.bytes.saturating_add(delta) > pre_cap {
                return Err((503, "Service Unavailable", "session buffer full"));
            }
            in_order
        };
        let global_cap = if is_in_order {
            MAX_TOTAL_SESSION_BUFFER_BYTES
        } else {
            MAX_TOTAL_OOO_BUFFER_BYTES
        };
        if t.total_buffered_bytes.saturating_add(delta) > global_cap {
            return Err((503, "Service Unavailable", "session buffer full"));
        }
        if let Some((ref sid, _)) = self.session_target
            && let Some(sess) = t.sessions.get_mut(sid)
        {
            sess.reserved_bytes += delta;
        }
        t.total_buffered_bytes += delta;
        self.bytes += delta;
        Ok(())
    }

    fn disarm(&mut self) -> usize {
        let b = self.bytes;
        self.bytes = 0;
        b
    }
}

impl Drop for BufferReservation<'_> {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        t.total_buffered_bytes = t.total_buffered_bytes.saturating_sub(self.bytes);
        if let Some((ref sid, gen_id)) = self.session_target
            && let Some(sess) = t.sessions.get_mut(sid)
            && sess.gen_id == gen_id
        {
            sess.reserved_bytes = sess.reserved_bytes.saturating_sub(self.bytes);
        }
        self.bytes = 0;
    }
}

fn is_valid_session_id(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= MAX_SID_BYTES
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Cancel-safe, lost-wakeup-free, ABA-safe dequeue from a `PacketUpSession`'s in-order `ready` queue.
async fn recv_packet_up_chunk(
    sessions: &Mutex<SessionTable>,
    sid: &str,
    expected_gen: u64,
    notify: &Notify,
) -> Option<Vec<u8>> {
    loop {
        // Register waiter BEFORE locking the table so a concurrent POST cannot lose a wakeup.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let mut table = sessions.lock().unwrap_or_else(|e| e.into_inner());
            let popped = {
                let sess = table.sessions.get_mut(sid)?;
                if sess.gen_id != expected_gen {
                    return None;
                }
                if let Some(chunk) = sess.ready.pop_front() {
                    let accounted = chunk.len().saturating_add(CHUNK_MEM_OVERHEAD);
                    sess.buffered_bytes = sess.buffered_bytes.saturating_sub(accounted);
                    Some((chunk, accounted))
                } else if sess.closed {
                    return None;
                } else {
                    None
                }
            };
            if let Some((chunk, accounted)) = popped {
                table.total_buffered_bytes = table.total_buffered_bytes.saturating_sub(accounted);
                return Some(chunk);
            }
        }
        notified.await;
    }
}

/// Native Rust VLESS v0 + XHTTP (`stream-one` & `packet-up`) server backed by `Outbound` + `ServerClientGuard`.
pub struct VlessXhttpServer {
    outbound: Arc<dyn Outbound>,
    guard: Arc<ServerClientGuard>,
    reload_mu: Mutex<()>,
    config: RwLock<VlessXhttpConfig>,
    sessions: Mutex<SessionTable>,
    conn_sem: Arc<Semaphore>,
    preauth_sem: Arc<Semaphore>,
    uplink_body_sem: Arc<Semaphore>,
}

impl VlessXhttpServer {
    pub fn new(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        config: VlessXhttpConfig,
    ) -> Arc<Self> {
        let specs: Vec<ClientSpec> = config
            .clients
            .iter()
            .map(|c| ClientSpec {
                id: c.canonical_id(),
                max_ips: c.max_ips,
            })
            .collect();
        guard.sync_clients(&specs);
        Self::new_without_guard_sync(outbound, guard, config)
    }

    /// Construct a `VlessXhttpServer` when the caller manages a shared `ServerClientGuard`
    /// (for example, when multiplexing VLESS XHTTP and FiniteProto on the same HTTP listener).
    pub fn new_without_guard_sync(
        outbound: Arc<dyn Outbound>,
        guard: Arc<ServerClientGuard>,
        mut config: VlessXhttpConfig,
    ) -> Arc<Self> {
        normalize_prefixes(&mut config.path_prefixes);

        Arc::new(Self {
            outbound,
            guard,
            reload_mu: Mutex::new(()),
            config: RwLock::new(config),
            sessions: Mutex::new(SessionTable::default()),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
            preauth_sem: Arc::new(Semaphore::new(MAX_PREAUTH_HANDLERS)),
            uplink_body_sem: Arc::new(Semaphore::new(MAX_AUTH_UPLINK_BODIES)),
        })
    }

    fn is_client_authorized(&self, uuid: Uuid) -> bool {
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        r.clients
            .iter()
            .any(|c| bool::from(c.uuid.as_bytes().ct_eq(uuid.as_bytes())))
    }

    fn is_raw_uuid_authorized(&self, raw_uuid: &[u8]) -> bool {
        if raw_uuid.len() != 16 {
            return false;
        }
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        let mut matched = false;
        for c in &r.clients {
            if bool::from(raw_uuid.ct_eq(c.uuid.as_bytes())) {
                matched = true;
            }
        }
        matched
    }

    fn live_acl_policy(&self) -> (DestinationAcl, bool, TargetResolveOptions) {
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        (r.acl, r.skip_dns_acl, r.resolve_opts.clone())
    }

    fn parse_vless_live(&self, buf: &[u8]) -> Result<ParsedVlessRequest, VlessParseError> {
        let r = self.config.read().unwrap_or_else(|e| e.into_inner());
        parse_vless_header(buf, &r.clients)
    }

    pub fn reload_config(&self, mut config: VlessXhttpConfig) {
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        normalize_prefixes(&mut config.path_prefixes);
        let specs: Vec<ClientSpec> = config
            .clients
            .iter()
            .map(|c| ClientSpec {
                id: c.canonical_id(),
                max_ips: c.max_ips,
            })
            .collect();
        // Sync guard BEFORE publishing new config so newly added clients are never spuriously rejected
        // and removed clients are immediately evicted and rejected by `guard.acquire`.
        self.guard.sync_clients(&specs);
        let mut w = self.config.write().unwrap_or_else(|e| e.into_inner());
        *w = config;
    }

    /// Reload VLESS XHTTP config without modifying `self.guard` (used when `self.guard` is
    /// synchronized centrally across multiplexed servers sharing one guard).
    /// Immediately kicks active `ConnKind::Direct` VLESS sessions for any UUID removed from
    /// VLESS so clients that remain authorized on another multiplexed protocol (e.g. FiniteProto)
    /// cannot retain stale VLESS tunnels.
    pub fn reload_config_without_guard_sync(&self, mut config: VlessXhttpConfig) {
        let _reload_guard = self.reload_mu.lock().unwrap_or_else(|e| e.into_inner());
        normalize_prefixes(&mut config.path_prefixes);
        let removed: Vec<String> = {
            let mut w = self.config.write().unwrap_or_else(|e| e.into_inner());
            let next_ids: std::collections::HashSet<Uuid> =
                config.clients.iter().map(|c| c.uuid).collect();
            let old_removed: Vec<String> = w
                .clients
                .iter()
                .filter(|c| !next_ids.contains(&c.uuid))
                .map(VlessClientSpec::canonical_id)
                .collect();
            *w = config;
            old_removed
        };
        for cid in removed {
            self.guard.kick_client_kind(&cid, ConnKind::Direct);
        }
    }

    /// Reap expired unauthenticated `packet-up` sessions (for custom/multiplexed accept loops).
    pub fn prune_expired_sessions(&self) {
        let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        table.prune_expired();
    }

    pub fn guard(&self) -> &Arc<ServerClientGuard> {
        &self.guard
    }

    pub async fn serve_listener(
        self: &Arc<Self>,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut prune_tick = tokio::time::interval(SESSION_PRUNE_INTERVAL);
        prune_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return Ok(()),
                _ = prune_tick.tick() => {
                    let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    table.prune_expired();
                }
                res = listener.accept() => match res {
                    Ok((stream, peer)) => {
                        let Ok(conn_permit) = self.conn_sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let srv = Arc::clone(self);
                        let peer_ip = peer.ip();
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _conn_permit = conn_permit;
                            let _ = srv.handle_http_conn(stream, peer_ip, conn_shutdown).await;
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

    pub async fn handle_http_conn<S>(
        &self,
        stream: S,
        peer_ip: IpAddr,
        shutdown: CancellationToken,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(preauth_permit) = self.preauth_sem.clone().try_acquire_owned() else {
            return Ok(());
        };
        let preauth_deadline = TokioInstant::now() + IO_HEADER_TIMEOUT;
        const ERROR_STATUS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

        enum HttpRoute {
            StreamOne {
                client_ip: String,
                transfer_chunked: bool,
                content_length: Option<u64>,
            },
            PacketUpDownlink {
                client_ip: String,
                sid: String,
            },
            PacketUpUplink {
                sid: String,
                seq: u64,
                transfer_chunked: bool,
                content_length: Option<u64>,
            },
            Error(u16, &'static str, &'static str),
        }

        let mut reader = BufReader::with_capacity(8192, stream);
        // Scope HTTP head parsing & routing so `Http1Head` and path strings are dropped BEFORE any
        // long-lived stream/relay await (keeps per-connection async state tiny on 128 MiB routers).
        let route = {
            let req = match tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                res = timeout_at(preauth_deadline, parse_http1_request_head(&mut reader)) => res,
            } {
                Ok(Ok(r)) => Some(r),
                Ok(Err(_)) => None,
                Err(_) => return Ok(()),
            };

            if let Some(req) = req {
                let matched = {
                    let r = self.config.read().unwrap_or_else(|e| e.into_inner());
                    let path_only = req.target.split('?').next().unwrap_or(&req.target);
                    match_prefix(path_only, &r.path_prefixes).map(|rest| {
                        let ip = resolve_client_ip(
                            peer_ip,
                            &req.headers,
                            &r.trusted_proxies,
                            r.trust_cf_connecting_ip,
                        );
                        (ip, rest.to_string())
                    })
                };

                match matched {
                    None => HttpRoute::Error(404, "Not Found", "not found"),
                    Some((client_ip, rest)) => {
                        let rest_trimmed = rest.trim_start_matches('/');
                        if req.method == "POST" && rest_trimmed.is_empty() {
                            HttpRoute::StreamOne {
                                client_ip,
                                transfer_chunked: req.transfer_chunked,
                                content_length: req.content_length,
                            }
                        } else if req.method == "GET"
                            && !rest_trimmed.is_empty()
                            && !rest_trimmed.contains('/')
                        {
                            if req.transfer_chunked
                                || req.content_length.unwrap_or(0) > 0
                                || !reader.buffer().is_empty()
                            {
                                HttpRoute::Error(400, "Bad Request", "GET must not carry a body")
                            } else if !is_valid_session_id(rest_trimmed) {
                                HttpRoute::Error(400, "Bad Request", "invalid session id")
                            } else {
                                HttpRoute::PacketUpDownlink {
                                    client_ip,
                                    sid: rest_trimmed.to_string(),
                                }
                            }
                        } else if req.method == "POST"
                            && let Some((sid, seq_str)) = rest_trimmed.split_once('/')
                            && !sid.is_empty()
                            && !seq_str.contains('/')
                            && let Some(seq) = parse_ascii_u64(seq_str)
                        {
                            if !is_valid_session_id(sid) {
                                HttpRoute::Error(400, "Bad Request", "invalid session id")
                            } else {
                                HttpRoute::PacketUpUplink {
                                    sid: sid.to_string(),
                                    seq,
                                    transfer_chunked: req.transfer_chunked,
                                    content_length: req.content_length,
                                }
                            }
                        } else {
                            HttpRoute::Error(404, "Not Found", "not found")
                        }
                    }
                }
            } else {
                HttpRoute::Error(400, "Bad Request", "bad request")
            }
        };

        match route {
            HttpRoute::StreamOne {
                client_ip,
                transfer_chunked,
                content_length,
            } => {
                // XHTTP stream-one (full-duplex POST body -> chunked 200 OK response)
                self.handle_stream_one(
                    reader,
                    transfer_chunked,
                    content_length,
                    client_ip,
                    shutdown,
                    preauth_permit,
                    preauth_deadline,
                )
                .await
            }
            HttpRoute::PacketUpDownlink { client_ip, sid } => {
                // XHTTP packet-up downlink: GET <prefix><session_id>
                self.handle_packet_up_downlink(
                    reader.into_inner(),
                    sid,
                    client_ip,
                    shutdown,
                    preauth_permit,
                    preauth_deadline,
                )
                .await
            }
            HttpRoute::PacketUpUplink {
                sid,
                seq,
                transfer_chunked,
                content_length,
            } => {
                // XHTTP packet-up uplink: POST <prefix><session_id>/<seq>
                self.handle_packet_up_uplink(
                    reader,
                    transfer_chunked,
                    content_length,
                    sid,
                    seq,
                    shutdown,
                    preauth_permit,
                    preauth_deadline,
                )
                .await
            }
            HttpRoute::Error(code, reason, msg) => {
                drop(preauth_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, code, reason, msg),
                )
                .await;
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_stream_one<S>(
        &self,
        mut reader: BufReader<S>,
        transfer_chunked: bool,
        content_length: Option<u64>,
        client_ip: String,
        shutdown: CancellationToken,
        preauth_permit: OwnedSemaphorePermit,
        init_deadline: TokioInstant,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        const ERROR_STATUS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
        let mut init_buf = Vec::with_capacity(512);
        let mut body_reader = HttpBodyReader::new(transfer_chunked, content_length, true);

        let parsed = loop {
            match self.parse_vless_live(&init_buf) {
                Ok(p) => break p,
                Err(VlessParseError::NeedMoreData) => {
                    if init_buf.len() > 4096 {
                        drop(preauth_permit);
                        let mut s = reader.into_inner();
                        let _ = cancel_or_timeout(
                            ERROR_STATUS_WRITE_TIMEOUT,
                            &shutdown,
                            write_http_status(&mut s, 400, "Bad Request", "vless header too large"),
                        )
                        .await;
                        return Ok(());
                    }
                    let chunk = match tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        res = timeout_at(init_deadline, body_reader.read_chunk(&mut reader)) => res,
                    } {
                        Ok(Ok(Some(c))) => c,
                        Ok(Ok(None)) | Ok(Err(_)) => {
                            drop(preauth_permit);
                            let mut s = reader.into_inner();
                            let _ = cancel_or_timeout(
                                ERROR_STATUS_WRITE_TIMEOUT,
                                &shutdown,
                                write_http_status(
                                    &mut s,
                                    400,
                                    "Bad Request",
                                    "truncated vless header",
                                ),
                            )
                            .await;
                            return Ok(());
                        }
                        Err(_) => return Ok(()),
                    };
                    init_buf.extend_from_slice(&chunk);
                }
                Err(VlessParseError::Unauthorized) => {
                    drop(preauth_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 403, "Forbidden", "unauthorized"),
                    )
                    .await;
                    return Ok(());
                }
                Err(VlessParseError::InvalidHeader) => {
                    drop(preauth_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 400, "Bad Request", "invalid vless header"),
                    )
                    .await;
                    return Ok(());
                }
            }
        };

        // Release `init_buf` immediately after extracting leftover initial payload bytes (L1).
        let mut initial_payload = init_buf[parsed.header_len..].to_vec();
        drop(init_buf);

        let (live_acl, live_skip_dns_acl, live_resolve_opts) = self.live_acl_policy();
        let is_port53_forward =
            parsed.target.port() == 53 && live_resolve_opts.dns_forward_port53.is_some();
        if !is_port53_forward {
            let host = parsed.target.host_string();
            if !live_acl.check_host(&host) {
                drop(host);
                drop(preauth_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 403, "Forbidden", "destination blocked by ACL"),
                )
                .await;
                return Ok(());
            }
        }

        if !self.is_client_authorized(parsed.client_uuid) {
            drop(preauth_permit);
            let mut s = reader.into_inner();
            let _ = cancel_or_timeout(
                ERROR_STATUS_WRITE_TIMEOUT,
                &shutdown,
                write_http_status(&mut s, 403, "Forbidden", "unauthorized"),
            )
            .await;
            return Ok(());
        }

        let lease = {
            let client_id = parsed.client_uuid.hyphenated().to_string();
            let res = self.guard.acquire(&client_id, &client_ip, ConnKind::Direct);
            drop(client_id);
            drop(client_ip);
            match res {
                Ok(l) => l,
                Err(_) => {
                    drop(preauth_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 429, "Too Many Requests", "ip limit or blocked"),
                    )
                    .await;
                    return Ok(());
                }
            }
        };
        if !self.is_client_authorized(parsed.client_uuid) {
            drop(preauth_permit);
            let mut s = reader.into_inner();
            let _ = cancel_or_timeout(
                ERROR_STATUS_WRITE_TIMEOUT,
                &shutdown,
                write_http_status(&mut s, 403, "Forbidden", "unauthorized"),
            )
            .await;
            return Ok(());
        }
        drop(preauth_permit);

        let (stop, _stop_guard) = link_cancellation(lease.cancel_token(), shutdown);

        // Defer-dial SNI/Host sniffing when the client split the VLESS header and first TLS/HTTP chunk.
        if parsed.command == VLESS_CMD_TCP
            && initial_payload.is_empty()
            && crate::util::should_defer_dial_for_sniff(&parsed.target, &live_resolve_opts)
        {
            let sniff_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                r = tokio::time::timeout(
                    crate::util::SNIFF_DEFER_TIMEOUT,
                    body_reader.read_chunk(&mut reader),
                ) => r,
            };
            match sniff_res {
                Ok(Ok(Some(c))) => {
                    initial_payload.extend_from_slice(&c);
                }
                Ok(Ok(None)) | Err(_) => {
                    // Clean client half-close or sniff timeout; proceed to dial.
                }
                Ok(Err(_)) => {
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        IO_HEADER_TIMEOUT,
                        &stop,
                        write_http_status(&mut s, 400, "Bad Request", "malformed xhttp body"),
                    )
                    .await;
                    return Ok(());
                }
            }
        }

        // Post-DNS ACL validation + pinned multi-IP failover (prevents DNS rebinding & supports IPv4-only routers).
        let dial_deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
        let sniff_payload = (parsed.command == VLESS_CMD_TCP).then_some(initial_payload.as_slice());
        let dial_targets = match tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            res = timeout_at(
                dial_deadline,
                resolve_and_check_targets_with_options(
                    &parsed.target,
                    sniff_payload,
                    live_acl,
                    live_skip_dns_acl,
                    &live_resolve_opts,
                ),
            ) => res,
        } {
            Ok(Ok(t)) => t,
            Ok(Err(ResolveAclError::Blocked)) => {
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    IO_HEADER_TIMEOUT,
                    &stop,
                    write_http_status(&mut s, 403, "Forbidden", "destination blocked by ACL"),
                )
                .await;
                return Ok(());
            }
            Ok(Err(ResolveAclError::ResolveFailed)) | Err(_) => {
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    IO_HEADER_TIMEOUT,
                    &stop,
                    write_http_status(&mut s, 502, "Bad Gateway", "upstream dns resolve failed"),
                )
                .await;
                return Ok(());
            }
        };
        let command = parsed.command;
        drop(parsed);

        if command == VLESS_CMD_TCP {
            let Some(mut upstream) =
                dial_tcp_targets(&*self.outbound, &dial_targets, dial_deadline, &stop).await
            else {
                if !stop.is_cancelled() {
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        IO_HEADER_TIMEOUT,
                        &stop,
                        write_http_status(&mut s, 502, "Bad Gateway", "upstream dial failed"),
                    )
                    .await;
                }
                return Ok(());
            };
            drop(dial_targets);

            // Send HTTP 200 chunked header + VLESS response header [0x00, 0x00]
            let hdr_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                let s = reader.get_mut();
                write_xhttp_stream_headers(s).await?;
                write_http_chunk(s, &[0x00, 0x00]).await?;
                s.flush().await
            })
            .await;
            if !matches!(hdr_res, Some(Ok(()))) {
                return Ok(());
            }

            if !initial_payload.is_empty() {
                let n = initial_payload.len() as u64;
                let init_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                    upstream.write_all(&initial_payload).await?;
                    upstream.flush().await
                })
                .await;
                drop(initial_payload);
                if !matches!(init_res, Some(Ok(()))) {
                    return Ok(());
                }
                lease.record_activity(n, 0);
            } else {
                drop(initial_payload);
            }

            let buffered_tail = reader.buffer().to_vec();
            let raw_stream = reader.into_inner();
            let (raw_rd, mut raw_wr) = tokio::io::split(raw_stream);
            let chained_rd = BufReader::new(DrainPrefixReader::new(buffered_tail, raw_rd));
            let (mut up_rd, mut up_wr) = tokio::io::split(upstream);

            relay_stream_one_tcp(
                chained_rd,
                &mut raw_wr,
                body_reader,
                &mut up_rd,
                &mut up_wr,
                &lease,
                stop,
                HALF_CLOSE_IDLE_TIMEOUT,
                TCP_RELAY_IDLE_TIMEOUT,
            )
            .await
        } else {
            let Some((pkt_stream, dial_target)) =
                dial_udp_targets(&*self.outbound, &dial_targets, dial_deadline, &stop).await
            else {
                if !stop.is_cancelled() {
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        IO_HEADER_TIMEOUT,
                        &stop,
                        write_http_status(&mut s, 502, "Bad Gateway", "upstream udp failed"),
                    )
                    .await;
                }
                return Ok(());
            };
            drop(dial_targets);

            let hdr_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                let s = reader.get_mut();
                write_xhttp_stream_headers(s).await?;
                write_http_chunk(s, &[0x00, 0x00]).await?;
                s.flush().await
            })
            .await;
            if !matches!(hdr_res, Some(Ok(()))) {
                return Ok(());
            }

            let buffered_tail = reader.buffer().to_vec();
            let raw_stream = reader.into_inner();
            let (raw_rd, mut raw_wr) = tokio::io::split(raw_stream);
            let chained_rd = BufReader::new(DrainPrefixReader::new(buffered_tail, raw_rd));

            relay_stream_one_udp(
                chained_rd,
                &mut raw_wr,
                body_reader,
                &*pkt_stream,
                &dial_target,
                initial_payload,
                &lease,
                stop,
                UDP_IDLE_TIMEOUT,
                UDP_HALF_CLOSE_GRACE,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_packet_up_uplink<S>(
        &self,
        mut reader: BufReader<S>,
        transfer_chunked: bool,
        content_length: Option<u64>,
        sid: String,
        seq: u64,
        shutdown: CancellationToken,
        preauth_permit: OwnedSemaphorePermit,
        preauth_deadline: TokioInstant,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        const ERROR_STATUS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
        if let Some(cl) = content_length
            && cl > MAX_PACKET_UP_BODY_BYTES as u64
        {
            drop(preauth_permit);
            let mut s = reader.into_inner();
            let _ = cancel_or_timeout(
                ERROR_STATUS_WRITE_TIMEOUT,
                &shutdown,
                write_http_status(&mut s, 413, "Payload Too Large", "body too large"),
            )
            .await;
            return Ok(());
        }

        type HttpErr = (u16, &'static str, &'static str);
        enum PreCheck<'a> {
            Duplicate,
            Allow {
                expected_gen: Option<u64>,
                is_authenticated: bool,
                reservation: BufferReservation<'a>,
            },
        }

        // Fast pre-body validation + minimal `CHUNK_MEM_OVERHEAD` reservation (actual body bytes are
        // reserved incrementally via `reservation.try_grow` as chunks arrive).
        let pre_check: Result<PreCheck<'_>, HttpErr> = {
            let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            table.prune_expired();
            let total_used = table.total_buffered_bytes;

            if let Some(sess) = table.sessions.get_mut(&sid) {
                if sess.closed {
                    Err((410, "Gone", "session closed"))
                } else if seq < sess.next_seq || sess.pending.contains_key(&seq) {
                    Ok(PreCheck::Duplicate)
                } else {
                    let (max_buf, max_pending, max_window) = sess.limits();
                    if seq.saturating_sub(sess.next_seq) >= max_window {
                        Err((400, "Bad Request", "sequence out of window"))
                    } else if seq != sess.next_seq && sess.pending.len() >= max_pending {
                        Err((503, "Service Unavailable", "too many out-of-order chunks"))
                    } else {
                        let is_in_order = seq == sess.next_seq;
                        let effective_max = if is_in_order {
                            max_buf
                        } else {
                            sess.ooo_byte_cap()
                        };
                        let global_cap = if is_in_order {
                            MAX_TOTAL_SESSION_BUFFER_BYTES
                        } else {
                            MAX_TOTAL_OOO_BUFFER_BYTES
                        };
                        let sess_rem = effective_max.saturating_sub(sess.used_bytes());
                        let global_rem = global_cap.saturating_sub(total_used);
                        let avail = sess_rem.min(global_rem);
                        let min_need = content_length
                            .map(|cl| (cl as usize).saturating_add(CHUNK_MEM_OVERHEAD))
                            .unwrap_or(CHUNK_MEM_OVERHEAD);
                        if min_need > avail {
                            Err((503, "Service Unavailable", "session buffer full"))
                        } else {
                            let gen_id = sess.gen_id;
                            let is_authenticated = sess.authenticated;
                            sess.reserved_bytes += CHUNK_MEM_OVERHEAD;
                            table.total_buffered_bytes += CHUNK_MEM_OVERHEAD;
                            Ok(PreCheck::Allow {
                                expected_gen: Some(gen_id),
                                is_authenticated,
                                reservation: BufferReservation {
                                    table: &self.sessions,
                                    session_target: Some((sid.clone(), gen_id)),
                                    seq,
                                    bytes: CHUNK_MEM_OVERHEAD,
                                },
                            })
                        }
                    }
                }
            } else if seq >= MAX_PREAUTH_PENDING_SEQS as u64 {
                Err((400, "Bad Request", "sequence out of window"))
            } else if !transfer_chunked && content_length.unwrap_or(0) == 0 {
                // Reject empty POST-before-GET requests before allocating any session state.
                Err((400, "Bad Request", "empty initial chunk"))
            } else if table.preauth_count() >= MAX_PREAUTH_SESSIONS
                && table.post_only_preauth_count() == 0
            {
                // All pre-auth slots are active GET downlinks; do not evict GET downlinks for a POST-only request.
                Err((503, "Service Unavailable", "too many sessions"))
            } else {
                let is_in_order = seq == 0;
                let pre_cap = if is_in_order {
                    MAX_PREAUTH_SESSION_BYTES
                } else {
                    MAX_PREAUTH_SESSION_BYTES / 2
                };
                let global_cap = if is_in_order {
                    MAX_TOTAL_SESSION_BUFFER_BYTES
                } else {
                    MAX_TOTAL_OOO_BUFFER_BYTES
                };
                let global_rem = global_cap.saturating_sub(total_used);
                let avail = pre_cap.min(global_rem);
                let min_need = content_length
                    .map(|cl| (cl as usize).saturating_add(CHUNK_MEM_OVERHEAD))
                    .unwrap_or(CHUNK_MEM_OVERHEAD);
                if min_need > avail {
                    Err((503, "Service Unavailable", "session buffer full"))
                } else {
                    table.total_buffered_bytes += CHUNK_MEM_OVERHEAD;
                    Ok(PreCheck::Allow {
                        expected_gen: None,
                        is_authenticated: false,
                        reservation: BufferReservation {
                            table: &self.sessions,
                            session_target: None,
                            seq,
                            bytes: CHUNK_MEM_OVERHEAD,
                        },
                    })
                }
            }
        };

        let (expected_gen, is_authenticated, mut reservation) = match pre_check {
            Ok(PreCheck::Duplicate) => {
                drop(preauth_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 200, "OK", ""),
                )
                .await;
                return Ok(());
            }
            Ok(PreCheck::Allow {
                expected_gen,
                is_authenticated,
                reservation,
            }) => (expected_gen, is_authenticated, reservation),
            Err((code, reason, msg)) => {
                drop(preauth_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, code, reason, msg),
                )
                .await;
                return Ok(());
            }
        };

        // Release `preauth_sem` for authenticated sessions and switch to dedicated bounded uplink semaphore
        // so high-concurrency authenticated POST uploads cannot starve new handshakes.
        let _body_permit: OwnedSemaphorePermit = if is_authenticated {
            drop(preauth_permit);
            let Ok(up_permit) = self.uplink_body_sem.clone().try_acquire_owned() else {
                drop(reservation);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 503, "Service Unavailable", "too many uplinks"),
                )
                .await;
                return Ok(());
            };
            up_permit
        } else {
            preauth_permit
        };

        // RFC 9112: POST without Content-Length and without Transfer-Encoding has a 0-byte body.
        // Single overall deadline prevents 1-byte Slowloris trickles from resetting the timeout;
        // unauthenticated uplinks share `preauth_deadline` from connection start.
        let mut body_reader = HttpBodyReader::new(transfer_chunked, content_length, false);
        let mut body = Vec::new();
        let body_deadline = if is_authenticated {
            TokioInstant::now() + IO_HEADER_TIMEOUT
        } else {
            preauth_deadline
        };
        loop {
            let chunk = match tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                res = timeout_at(body_deadline, body_reader.read_chunk(&mut reader)) => res,
            } {
                Ok(Ok(Some(c))) => c,
                Ok(Ok(None)) => break,
                Ok(Err(_)) => {
                    drop(reservation);
                    drop(_body_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 400, "Bad Request", "malformed body"),
                    )
                    .await;
                    return Ok(());
                }
                Err(_) => return Ok(()),
            };
            let next_len = body.len().saturating_add(chunk.len());
            if next_len > MAX_PACKET_UP_BODY_BYTES {
                drop(reservation);
                drop(_body_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 413, "Payload Too Large", "body too large"),
                )
                .await;
                return Ok(());
            }
            if let Err((code, reason, msg)) = reservation.try_grow(chunk.len()) {
                drop(reservation);
                drop(_body_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, code, reason, msg),
                )
                .await;
                return Ok(());
            }
            body.extend_from_slice(&chunk);
        }

        // For brand-new POST-before-GET sessions, reject empty bodies or invalid/unauthorized seq=0 VLESS prefixes
        // BEFORE touching `SessionTable` (checked outside mutex to keep strict leaf lock discipline).
        if expected_gen.is_none() {
            if body.is_empty() {
                drop(reservation);
                drop(_body_permit);
                let mut s = reader.into_inner();
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 400, "Bad Request", "empty initial chunk"),
                )
                .await;
                return Ok(());
            }
            if seq == 0 {
                if body[0] != 0x00 {
                    drop(reservation);
                    drop(_body_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 400, "Bad Request", "invalid vless header"),
                    )
                    .await;
                    return Ok(());
                }
                if body.len() >= 17 && !self.is_raw_uuid_authorized(&body[1..17]) {
                    drop(reservation);
                    drop(_body_permit);
                    let mut s = reader.into_inner();
                    let _ = cancel_or_timeout(
                        ERROR_STATUS_WRITE_TIMEOUT,
                        &shutdown,
                        write_http_status(&mut s, 403, "Forbidden", "unauthorized"),
                    )
                    .await;
                    return Ok(());
                }
            }
        }

        // Release any geometric `Vec` capacity slack before storing `body` in `SessionTable` so
        // queued chunks cannot exceed `MAX_SESSION_BUFFER_BYTES` / `MAX_TOTAL_SESSION_BUFFER_BYTES` in live heap.
        body.shrink_to_fit();

        let enqueue_res: Result<(), HttpErr> = {
            let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            table.prune_expired();
            let reserved_for_session = reservation.session_target.is_some();
            let reserved_bytes = reservation.bytes;

            let ensure_res: Result<(), HttpErr> = match expected_gen {
                Some(exp_gen) => match table.sessions.get(&sid) {
                    // Never resurrect a closed or replaced session (ABA-safe).
                    Some(sess) if sess.gen_id == exp_gen && !sess.closed => Ok(()),
                    _ => Err((410, "Gone", "session closed")),
                },
                None => {
                    if !table.sessions.contains_key(&sid) {
                        // Validate ALL limits BEFORE inserting so no empty zombie session can ever leak.
                        let accounted = body.len().saturating_add(CHUNK_MEM_OVERHEAD);
                        let pre_cap = if seq == 0 {
                            MAX_PREAUTH_SESSION_BYTES
                        } else {
                            MAX_PREAUTH_SESSION_BYTES / 2
                        };
                        if seq >= MAX_PREAUTH_PENDING_SEQS as u64 {
                            Err((400, "Bad Request", "sequence out of window"))
                        } else if accounted > pre_cap {
                            Err((503, "Service Unavailable", "session buffer full"))
                        } else {
                            let need_evict = table.post_only_preauth_count()
                                >= MAX_PREAUTH_POST_ONLY_SESSIONS
                                || table.preauth_count() >= MAX_PREAUTH_SESSIONS;
                            if need_evict && !table.evict_oldest_preauth(false) {
                                Err((503, "Service Unavailable", "too many sessions"))
                            } else {
                                let gen_id = table.alloc_gen();
                                table
                                    .sessions
                                    .insert(sid.clone(), PacketUpSession::new(gen_id, false));
                                Ok(())
                            }
                        }
                    } else {
                        Ok(())
                    }
                }
            };

            ensure_res.and_then(|()| {
                let accounted = body.len().saturating_add(CHUNK_MEM_OVERHEAD);
                let committed = {
                    let sess =
                        table
                            .sessions
                            .get_mut(&sid)
                            .ok_or((410, "Gone", "session closed"))?;
                    if sess.closed {
                        return Err((410, "Gone", "session closed"));
                    }
                    if seq < sess.next_seq || sess.pending.contains_key(&seq) {
                        // Duplicate / already delivered sequence -> idempotent 200 OK (reservation dropped below).
                        return Ok(());
                    }
                    let (max_buf, max_pending, max_window) = sess.limits();
                    if seq.saturating_sub(sess.next_seq) >= max_window {
                        return Err((400, "Bad Request", "sequence out of window"));
                    }
                    if seq != sess.next_seq && sess.pending.len() >= max_pending {
                        return Err((503, "Service Unavailable", "too many out-of-order chunks"));
                    }
                    let effective_max = if seq == sess.next_seq {
                        max_buf
                    } else {
                        sess.ooo_byte_cap()
                    };
                    let effective_used = if reserved_for_session {
                        sess.used_bytes().saturating_sub(reserved_bytes)
                    } else {
                        sess.used_bytes()
                    };
                    if effective_used.saturating_add(accounted) > effective_max {
                        return Err((503, "Service Unavailable", "session buffer full"));
                    }

                    if reserved_for_session {
                        sess.reserved_bytes = sess.reserved_bytes.saturating_sub(reserved_bytes);
                    }
                    sess.buffered_bytes += accounted;
                    sess.pending.insert(seq, body);

                    let mut moved = false;
                    while let Some(next_chunk) = sess.pending.remove(&sess.next_seq) {
                        sess.next_seq = sess.next_seq.saturating_add(1);
                        sess.ready.push_back(next_chunk);
                        moved = true;
                    }
                    if moved {
                        sess.notify.notify_one();
                    }
                    true
                };
                if committed {
                    let released = reservation.disarm();
                    table.total_buffered_bytes = table
                        .total_buffered_bytes
                        .saturating_sub(released)
                        .saturating_add(accounted);
                }
                Ok(())
            })
        };

        // Release any uncommitted reservation and body/preauth permit before flushing HTTP status.
        drop(reservation);
        drop(_body_permit);

        let mut s = reader.into_inner();
        match enqueue_res {
            Ok(()) => {
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, 200, "OK", ""),
                )
                .await;
            }
            Err((code, reason, msg)) => {
                let _ = cancel_or_timeout(
                    ERROR_STATUS_WRITE_TIMEOUT,
                    &shutdown,
                    write_http_status(&mut s, code, reason, msg),
                )
                .await;
            }
        }
        Ok(())
    }

    async fn handle_packet_up_downlink<S>(
        &self,
        mut stream: S,
        sid: String,
        client_ip: String,
        shutdown: CancellationToken,
        preauth_permit: OwnedSemaphorePermit,
        preauth_deadline: TokioInstant,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let attach_res: Result<(u64, Arc<Notify>), (u16, &'static str, &'static str)> = {
            let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            table.prune_expired();
            if let Some(sess) = table.sessions.get_mut(&sid) {
                if sess.downlink_attached || sess.closed {
                    Err((409, "Conflict", "duplicate session"))
                } else {
                    sess.downlink_attached = true;
                    Ok((sess.gen_id, Arc::clone(&sess.notify)))
                }
            } else {
                if table.preauth_count() >= MAX_PREAUTH_SESSIONS {
                    table.evict_oldest_preauth(true);
                }
                if table.preauth_count() >= MAX_PREAUTH_SESSIONS {
                    Err((503, "Service Unavailable", "too many sessions"))
                } else {
                    let gen_id = table.alloc_gen();
                    let sess = PacketUpSession::new(gen_id, true);
                    let notify = Arc::clone(&sess.notify);
                    table.sessions.insert(sid.clone(), sess);
                    Ok((gen_id, notify))
                }
            }
        };

        let (session_gen, notify) = match attach_res {
            Ok(v) => v,
            Err((code, reason, msg)) => {
                drop(preauth_permit);
                let _ = cancel_or_timeout(
                    Duration::from_secs(2),
                    &shutdown,
                    write_http_status(&mut stream, code, reason, msg),
                )
                .await;
                return Ok(());
            }
        };

        struct SessionCleanup<'a> {
            table: &'a Mutex<SessionTable>,
            sid: String,
            gen_id: u64,
        }
        impl Drop for SessionCleanup<'_> {
            fn drop(&mut self) {
                let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
                t.remove_if_gen(&self.sid, self.gen_id);
            }
        }
        let _cleanup = SessionCleanup {
            table: &self.sessions,
            sid: sid.clone(),
            gen_id: session_gen,
        };

        let (mut dl_rd, mut dl_wr) = tokio::io::split(stream);

        // Immediately send HTTP 200 chunked headers so XHTTP clients start sending seq=0 POSTs.
        let hdr_res = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            r = timeout_at(preauth_deadline, async {
                write_xhttp_stream_headers(&mut dl_wr).await?;
                dl_wr.flush().await
            }) => r,
        };
        if !matches!(hdr_res, Ok(Ok(()))) {
            return Ok(());
        }

        // Read VLESS header from incoming seq=0,1,... POST chunks under a single tight pre-auth deadline.
        let mut init_buf = Vec::with_capacity(512);
        let init_deadline = (TokioInstant::now() + PREAUTH_GET_TIMEOUT).min(preauth_deadline);
        let parsed = loop {
            match self.parse_vless_live(&init_buf) {
                Ok(p) => break p,
                Err(VlessParseError::NeedMoreData) => {
                    if init_buf.len() > 4096 {
                        return Ok(());
                    }
                    let chunk = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => return Ok(()),
                        res = timeout_at(
                            init_deadline,
                            recv_packet_up_chunk(&self.sessions, &sid, session_gen, &notify),
                        ) => match res {
                            Ok(Some(c)) => c,
                            _ => return Ok(()),
                        }
                    };
                    init_buf.extend_from_slice(&chunk);
                }
                Err(_) => return Ok(()),
            }
        };

        // Release `init_buf` immediately after extracting leftover initial payload bytes (L1).
        let mut initial_payload = init_buf[parsed.header_len..].to_vec();
        drop(init_buf);

        let (live_acl, live_skip_dns_acl, live_resolve_opts) = self.live_acl_policy();
        let is_port53_forward =
            parsed.target.port() == 53 && live_resolve_opts.dns_forward_port53.is_some();
        if !is_port53_forward && !live_acl.check_host(&parsed.target.host_string()) {
            return Ok(());
        }

        if !self.is_client_authorized(parsed.client_uuid) {
            return Ok(());
        }

        // Promote session from pre-auth pool to authenticated pool (ABA-safe via `session_gen`).
        {
            let mut table = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if table.auth_count() >= MAX_AUTH_SESSIONS {
                return Ok(());
            }
            let Some(sess) = table.sessions.get_mut(&sid) else {
                return Ok(());
            };
            if sess.gen_id != session_gen || sess.closed {
                return Ok(());
            }
            sess.authenticated = true;
        }

        let lease = {
            let client_id = parsed.client_uuid.hyphenated().to_string();
            let res = self.guard.acquire(&client_id, &client_ip, ConnKind::Direct);
            drop(client_id);
            drop(client_ip);
            let Ok(lease) = res else {
                return Ok(());
            };
            lease
        };
        if !self.is_client_authorized(parsed.client_uuid) {
            return Ok(());
        }
        drop(preauth_permit);

        let (stop, _stop_guard) = link_cancellation(lease.cancel_token(), shutdown);

        // Defer-dial SNI/Host sniffing when seq=0 carried only the VLESS header and seq=1 has ClientHello/HTTP.
        if parsed.command == VLESS_CMD_TCP
            && initial_payload.is_empty()
            && crate::util::should_defer_dial_for_sniff(&parsed.target, &live_resolve_opts)
        {
            let sniff_res = tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => return Ok(()),
                r = tokio::time::timeout(
                    crate::util::SNIFF_DEFER_TIMEOUT,
                    recv_packet_up_chunk(&self.sessions, &sid, session_gen, &notify),
                ) => r,
            };
            if let Ok(Some(c)) = sniff_res {
                initial_payload.extend_from_slice(&c);
            }
        }

        let dial_deadline = TokioInstant::now() + UPSTREAM_DIAL_TIMEOUT;
        let sniff_payload = (parsed.command == VLESS_CMD_TCP).then_some(initial_payload.as_slice());
        let dial_targets = match tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => return Ok(()),
            res = timeout_at(
                dial_deadline,
                resolve_and_check_targets_with_options(
                    &parsed.target,
                    sniff_payload,
                    live_acl,
                    live_skip_dns_acl,
                    &live_resolve_opts,
                ),
            ) => res,
        } {
            Ok(Ok(t)) => t,
            _ => return Ok(()),
        };
        let command = parsed.command;
        drop(parsed);

        if command == VLESS_CMD_UDP {
            let (pkt_stream, dial_target) = match tokio::select! {
                biased;
                _ = stop.cancelled() => None,
                _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => None,
                res = dial_udp_targets(&*self.outbound, &dial_targets, dial_deadline, &stop) => res,
            } {
                Some(v) => v,
                None => return Ok(()),
            };
            drop(dial_targets);

            let vless_hdr_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                write_http_chunk(&mut dl_wr, &[0x00, 0x00]).await?;
                dl_wr.flush().await
            })
            .await;
            if !matches!(vless_hdr_res, Some(Ok(()))) {
                return Ok(());
            }

            return relay_packet_up_udp(
                &self.sessions,
                &sid,
                session_gen,
                &notify,
                &mut dl_rd,
                &mut dl_wr,
                &*pkt_stream,
                &dial_target,
                initial_payload,
                &lease,
                stop,
                UDP_IDLE_TIMEOUT,
            )
            .await;
        }

        let mut upstream = match tokio::select! {
            biased;
            _ = stop.cancelled() => None,
            _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => None,
            res = dial_tcp_targets(&*self.outbound, &dial_targets, dial_deadline, &stop) => res,
        } {
            Some(u) => u,
            None => return Ok(()),
        };
        drop(dial_targets);

        let vless_hdr_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
            write_http_chunk(&mut dl_wr, &[0x00, 0x00]).await?;
            dl_wr.flush().await
        })
        .await;
        if !matches!(vless_hdr_res, Some(Ok(()))) {
            return Ok(());
        }

        if !initial_payload.is_empty() {
            let n = initial_payload.len() as u64;
            let init_res = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop, async {
                upstream.write_all(&initial_payload).await?;
                upstream.flush().await
            })
            .await;
            drop(initial_payload);
            if !matches!(init_res, Some(Ok(()))) {
                return Ok(());
            }
            lease.record_activity(n, 0);
        } else {
            drop(initial_payload);
        }

        let (mut up_rd, mut up_wr) = tokio::io::split(upstream);
        let idle = IdleTracker::new();
        let stop_c2u = stop.clone();
        let stop_u2c = stop.clone();
        let stop_eof = stop.clone();
        let stop_idle = stop.clone();

        let idle_watcher = async {
            wait_idle_expired(&idle, TCP_RELAY_IDLE_TIMEOUT, &stop_idle).await;
            if !stop_idle.is_cancelled() {
                stop_idle.cancel();
            }
        };

        let dl_eof_watcher = async {
            tokio::select! {
                biased;
                _ = stop_eof.cancelled() => {}
                _ = wait_downlink_close_or_unexpected_data(&mut dl_rd) => {
                    stop_eof.cancel();
                }
            }
        };

        let c2u = async {
            loop {
                let maybe_chunk = tokio::select! {
                    biased;
                    _ = stop_c2u.cancelled() => break,
                    c = recv_packet_up_chunk(&self.sessions, &sid, session_gen, &notify) => c,
                };
                match maybe_chunk {
                    Some(chunk) if !chunk.is_empty() => {
                        let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2u, async {
                            up_wr.write_all(&chunk).await?;
                            up_wr.flush().await
                        })
                        .await;
                        if !matches!(wres, Some(Ok(()))) {
                            stop_c2u.cancel();
                            break;
                        }
                        idle.touch();
                        lease.record_activity(chunk.len() as u64, 0);
                    }
                    Some(_) => {}
                    None => {
                        let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2u, up_wr.shutdown())
                            .await;
                        break;
                    }
                }
            }
        };

        let u2c = async {
            let mut dn_buf = vec![0u8; RELAY_CHUNK_SIZE];
            loop {
                let n = tokio::select! {
                    biased;
                    _ = stop_u2c.cancelled() => break,
                    res = up_rd.read(&mut dn_buf) => match res {
                        Ok(0) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                                write_http_chunk_end(&mut dl_wr).await?;
                                dl_wr.flush().await
                            }).await;
                            stop_u2c.cancel();
                            break;
                        }
                        Ok(n) => n,
                        Err(_) => {
                            stop_u2c.cancel();
                            break;
                        }
                    }
                };
                let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                    write_http_chunk(&mut dl_wr, &dn_buf[..n]).await?;
                    dl_wr.flush().await
                })
                .await;
                if !matches!(wres, Some(Ok(()))) {
                    stop_u2c.cancel();
                    break;
                }
                idle.touch();
                lease.record_activity(0, n as u64);
            }
        };

        tokio::join!(c2u, u2c, dl_eof_watcher, idle_watcher);
        stop.cancel();
        Ok(())
    }
}

/// Reads an optional buffered prefix once and immediately frees its heap allocation once drained.
struct DrainPrefixReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> DrainPrefixReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for DrainPrefixReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// Returns immediately on TCP EOF, error, OR any unexpected unsolicited bytes after GET headers.
async fn wait_downlink_close_or_unexpected_data<R: AsyncRead + Unpin>(rd: &mut R) {
    let mut scratch = [0u8; 1];
    let _ = rd.read(&mut scratch).await;
}

/// Cancel-safe two-direction relay for VLESS TCP over XHTTP `stream-one`.
/// `body_reader.read_chunk` runs exclusively in `c2u`, so downlink traffic never cancels it mid-chunk.
/// Enforces both `half_close_idle` (after client EOF) and bidirectional `idle_timeout` (zombie WAN drops).
#[allow(clippy::too_many_arguments)]
async fn relay_stream_one_tcp<R, W, UR, UW>(
    mut client_rd: R,
    client_wr: &mut W,
    mut body_reader: HttpBodyReader,
    up_rd: &mut UR,
    up_wr: &mut UW,
    lease: &ClientLease,
    stop: CancellationToken,
    half_close_idle: Duration,
    idle_timeout: Duration,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let client_eof = CancellationToken::new();
    let idle = IdleTracker::new();
    let stop_c2u = stop.clone();
    let stop_u2c = stop.clone();
    let stop_idle = stop.clone();

    let idle_watcher = async {
        wait_idle_expired(&idle, idle_timeout, &stop_idle).await;
        if !stop_idle.is_cancelled() {
            stop_idle.cancel();
        }
    };

    let c2u = async {
        loop {
            let chunk_res = tokio::select! {
                biased;
                _ = stop_c2u.cancelled() => break,
                res = body_reader.read_chunk(&mut client_rd) => res,
            };
            match chunk_res {
                Ok(Some(chunk)) if !chunk.is_empty() => {
                    let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2u, async {
                        up_wr.write_all(&chunk).await?;
                        up_wr.flush().await
                    })
                    .await;
                    if !matches!(wres, Some(Ok(()))) {
                        stop_c2u.cancel();
                        break;
                    }
                    idle.touch();
                    lease.record_activity(chunk.len() as u64, 0);
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    client_eof.cancel();
                    let _ =
                        cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_c2u, up_wr.shutdown()).await;
                    break;
                }
                Err(_) => {
                    stop_c2u.cancel();
                    break;
                }
            }
        }
    };

    let u2c = async {
        let mut dn_buf = vec![0u8; RELAY_CHUNK_SIZE];
        loop {
            let n = if client_eof.is_cancelled() {
                tokio::select! {
                    biased;
                    _ = stop_u2c.cancelled() => break,
                    res = timeout(half_close_idle, up_rd.read(&mut dn_buf)) => match res {
                        Ok(Ok(0)) | Err(_) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                                write_http_chunk_end(client_wr).await?;
                                client_wr.flush().await
                            }).await;
                            stop_u2c.cancel();
                            break;
                        }
                        Ok(Ok(n)) => n,
                        Ok(Err(_)) => {
                            stop_u2c.cancel();
                            break;
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = stop_u2c.cancelled() => break,
                    _ = client_eof.cancelled() => continue,
                    res = up_rd.read(&mut dn_buf) => match res {
                        Ok(0) => {
                            let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                                write_http_chunk_end(client_wr).await?;
                                client_wr.flush().await
                            }).await;
                            stop_u2c.cancel();
                            break;
                        }
                        Ok(n) => n,
                        Err(_) => {
                            stop_u2c.cancel();
                            break;
                        }
                    }
                }
            };

            let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                write_http_chunk(client_wr, &dn_buf[..n]).await?;
                client_wr.flush().await
            })
            .await;
            if !matches!(wres, Some(Ok(()))) {
                stop_u2c.cancel();
                break;
            }
            idle.touch();
            lease.record_activity(0, n as u64);
        }
    };

    tokio::join!(c2u, u2c, idle_watcher);
    stop.cancel();
    Ok(())
}

/// Feed arbitrary-sized uplink bytes into VLESS UDP framing in 16 KiB slices so large
/// coalesced POST bodies (up to 256 KiB) never trip `MAX_UDP_ACC_BYTES` (128 KiB).
#[allow(clippy::too_many_arguments)]
async fn feed_vless_udp_bytes(
    udp_acc: &mut Vec<u8>,
    udp_pos: &mut usize,
    zero_frames: &mut usize,
    data: &[u8],
    pkt_stream: &dyn awgm_proto::PacketStream,
    dial_target: &TargetAddr,
    lease: &ClientLease,
    idle: &IdleTracker,
    stop: &CancellationToken,
) -> bool {
    for slice in data.chunks(RELAY_CHUNK_SIZE) {
        if udp_acc
            .len()
            .saturating_sub(*udp_pos)
            .saturating_add(slice.len())
            > MAX_UDP_ACC_BYTES
        {
            stop.cancel();
            return false;
        }
        udp_acc.extend_from_slice(slice);

        while udp_acc.len().saturating_sub(*udp_pos) >= 2 {
            let flen = u16::from_be_bytes([udp_acc[*udp_pos], udp_acc[*udp_pos + 1]]) as usize;
            if udp_acc.len() - *udp_pos < 2 + flen {
                break;
            }
            let frame_start = *udp_pos + 2;
            let frame_end = frame_start + flen;
            *udp_pos = frame_end;

            if flen == 0 {
                *zero_frames += 1;
                if *zero_frames > MAX_CONSECUTIVE_EMPTY_UDP_FRAMES {
                    stop.cancel();
                    return false;
                }
                continue;
            }
            *zero_frames = 0;

            let sres = cancel_or_timeout(
                RELAY_WRITE_TIMEOUT,
                stop,
                pkt_stream.send_to(&udp_acc[frame_start..frame_end], dial_target),
            )
            .await;
            if !matches!(sres, Some(Ok(_))) {
                stop.cancel();
                return false;
            }
            idle.touch();
            lease.record_activity(flen as u64, 0);
        }

        if *udp_pos == udp_acc.len() {
            udp_acc.clear();
            *udp_pos = 0;
        } else if *udp_pos > 0 && (*udp_pos >= 4096 || *udp_pos * 2 >= udp_acc.len()) {
            let rem = udp_acc.len() - *udp_pos;
            udp_acc.copy_within(*udp_pos.., 0);
            udp_acc.truncate(rem);
            *udp_pos = 0;
        }
    }
    true
}

/// Cancel-safe two-direction relay for VLESS UDP over XHTTP `packet-up`.
/// Bidirectional `idle` tracker ensures upload-heavy UDP streams stay alive while truly idle ones expire cleanly.
#[allow(clippy::too_many_arguments)]
async fn relay_packet_up_udp<R, W>(
    sessions: &Mutex<SessionTable>,
    sid: &str,
    session_gen: u64,
    notify: &Notify,
    dl_rd: &mut R,
    dl_wr: &mut W,
    pkt_stream: &dyn awgm_proto::PacketStream,
    dial_target: &TargetAddr,
    initial_payload: Vec<u8>,
    lease: &ClientLease,
    stop: CancellationToken,
    udp_idle_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let idle = IdleTracker::new();
    let stop_c2u = stop.clone();
    let stop_u2c = stop.clone();
    let stop_eof = stop.clone();

    let dl_eof_watcher = async {
        tokio::select! {
            biased;
            _ = stop_eof.cancelled() => {}
            _ = wait_downlink_close_or_unexpected_data(dl_rd) => {
                stop_eof.cancel();
            }
        }
    };

    let c2u = async {
        let mut udp_acc = Vec::new();
        let mut udp_pos: usize = 0;
        let mut zero_frames: usize = 0;

        if !initial_payload.is_empty()
            && !feed_vless_udp_bytes(
                &mut udp_acc,
                &mut udp_pos,
                &mut zero_frames,
                &initial_payload,
                pkt_stream,
                dial_target,
                lease,
                &idle,
                &stop_c2u,
            )
            .await
        {
            return;
        }
        drop(initial_payload);

        loop {
            let maybe_chunk = tokio::select! {
                biased;
                _ = stop_c2u.cancelled() => return,
                c = recv_packet_up_chunk(sessions, sid, session_gen, notify) => c,
            };
            match maybe_chunk {
                Some(chunk) => {
                    if !feed_vless_udp_bytes(
                        &mut udp_acc,
                        &mut udp_pos,
                        &mut zero_frames,
                        &chunk,
                        pkt_stream,
                        dial_target,
                        lease,
                        &idle,
                        &stop_c2u,
                    )
                    .await
                    {
                        return;
                    }
                }
                None => return,
            }
        }
    };

    let u2c = async {
        let mut recv_buf = vec![0u8; 65535];
        loop {
            let n = tokio::select! {
                biased;
                _ = stop_u2c.cancelled() => break,
                _ = wait_idle_expired(&idle, udp_idle_timeout, &stop_u2c) => {
                    let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                        write_http_chunk_end(dl_wr).await?;
                        dl_wr.flush().await
                    }).await;
                    stop_u2c.cancel();
                    break;
                }
                res = pkt_stream.recv_from(&mut recv_buf) => match res {
                    Ok((n, _)) => n,
                    Err(_) => {
                        stop_u2c.cancel();
                        break;
                    }
                }
            };
            if n > 0 && n <= u16::MAX as usize {
                let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                    write_vless_udp_http_chunk(dl_wr, &recv_buf[..n]).await?;
                    dl_wr.flush().await
                })
                .await;
                if !matches!(wres, Some(Ok(()))) {
                    stop_u2c.cancel();
                    break;
                }
                idle.touch();
                lease.record_activity(0, n as u64);
            }
        }
    };

    tokio::join!(c2u, u2c, dl_eof_watcher);
    stop.cancel();
    Ok(())
}

/// Cancel-safe two-direction relay for VLESS UDP over XHTTP `stream-one`.
/// Monitors client TCP close even after finite HTTP body EOF so completed DNS/UDP queries release
/// FDs, `conn_sem`, `ClientLease`, and `recv_buf` immediately instead of lingering for 30s (H1).
/// Bidirectional `idle` tracker ensures upload-heavy UDP flows stay alive (L1).
#[allow(clippy::too_many_arguments)]
async fn relay_stream_one_udp<R, W>(
    mut client_rd: R,
    client_wr: &mut W,
    mut body_reader: HttpBodyReader,
    pkt_stream: &dyn awgm_proto::PacketStream,
    dial_target: &TargetAddr,
    initial_payload: Vec<u8>,
    lease: &ClientLease,
    stop: CancellationToken,
    udp_idle_timeout: Duration,
    half_close_grace: Duration,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let idle = IdleTracker::new();
    let got_reply = AtomicBool::new(false);
    let client_tcp_eof = CancellationToken::new();
    let stop_c2u = stop.clone();
    let stop_u2c = stop.clone();

    let c2u = async {
        let mut udp_acc = Vec::new();
        let mut udp_pos: usize = 0;
        let mut zero_frames: usize = 0;

        if !initial_payload.is_empty()
            && !feed_vless_udp_bytes(
                &mut udp_acc,
                &mut udp_pos,
                &mut zero_frames,
                &initial_payload,
                pkt_stream,
                dial_target,
                lease,
                &idle,
                &stop_c2u,
            )
            .await
        {
            return;
        }
        drop(initial_payload);

        let mut body_eof = false;
        while !body_eof {
            let chunk_res = tokio::select! {
                biased;
                _ = stop_c2u.cancelled() => return,
                res = body_reader.read_chunk(&mut client_rd) => res,
            };
            match chunk_res {
                Ok(Some(chunk)) => {
                    if !feed_vless_udp_bytes(
                        &mut udp_acc,
                        &mut udp_pos,
                        &mut zero_frames,
                        &chunk,
                        pkt_stream,
                        dial_target,
                        lease,
                        &idle,
                        &stop_c2u,
                    )
                    .await
                    {
                        return;
                    }
                }
                Ok(None) => {
                    body_eof = true;
                }
                Err(_) => {
                    stop_c2u.cancel();
                    return;
                }
            }
        }

        drop(udp_acc);

        // Keep monitoring `client_rd` after finite HTTP body EOF to detect client disconnect immediately:
        // - RST / unexpected trailing bytes / EOF after a reply was already sent -> tear down immediately.
        // - Clean TCP half-close (FIN) before any reply -> shorten remaining wait to `half_close_grace`.
        let mut probe = [0u8; 1];
        let read_res = tokio::select! {
            biased;
            _ = stop_c2u.cancelled() => return,
            r = client_rd.read(&mut probe) => r,
        };
        match read_res {
            Ok(0) if !got_reply.load(Ordering::Acquire) => {
                client_tcp_eof.cancel();
            }
            _ => {
                stop_c2u.cancel();
            }
        }
    };

    let u2c = async {
        let mut recv_buf = vec![0u8; 65535];
        loop {
            // Single `select!` keeps `pkt_stream.recv_from` alive across `client_tcp_eof` transitions
            // so stream-framed UDP outbounds (VLESS/Trojan) are never cancelled mid-frame (R5-3).
            let n = tokio::select! {
                biased;
                _ = stop_u2c.cancelled() => break,
                _ = wait_udp_idle(
                    &idle,
                    udp_idle_timeout,
                    half_close_grace,
                    &client_tcp_eof,
                    &stop_u2c,
                ) => {
                    let _ = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                        write_http_chunk_end(client_wr).await?;
                        client_wr.flush().await
                    }).await;
                    stop_u2c.cancel();
                    break;
                }
                res = pkt_stream.recv_from(&mut recv_buf) => match res {
                    Ok((n, _)) => n,
                    Err(_) => {
                        stop_u2c.cancel();
                        break;
                    }
                }
            };
            if n > 0 && n <= u16::MAX as usize {
                let wres = cancel_or_timeout(RELAY_WRITE_TIMEOUT, &stop_u2c, async {
                    write_vless_udp_http_chunk(client_wr, &recv_buf[..n]).await?;
                    client_wr.flush().await
                })
                .await;
                if !matches!(wres, Some(Ok(()))) {
                    stop_u2c.cancel();
                    break;
                }
                got_reply.store(true, Ordering::Release);
                idle.touch();
                lease.record_activity(0, n as u64);
            }
        }
    };

    tokio::join!(c2u, u2c);
    stop.cancel();
    Ok(())
}

/// Waits until bidirectional UDP idle timeout expires; when `client_tcp_eof` fires, switches
/// internally to `half_close_grace` without requiring callers to cancel `PacketStream::recv_from`.
async fn wait_udp_idle(
    idle: &IdleTracker,
    normal_idle: Duration,
    half_close_grace: Duration,
    client_tcp_eof: &CancellationToken,
    stop: &CancellationToken,
) {
    loop {
        let eof = client_tcp_eof.is_cancelled();
        let limit = if eof { half_close_grace } else { normal_idle };
        let Some(rem) = idle.remaining(limit) else {
            return;
        };
        if eof {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(rem) => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return,
                _ = client_tcp_eof.cancelled() => {}
                _ = tokio::time::sleep(rem) => {}
            }
        }
    }
}

struct Http1Head {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    transfer_chunked: bool,
    content_length: Option<u64>,
}

async fn parse_http1_request_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Http1Head> {
    let mut total = 0usize;
    let first_bytes = read_bounded_line(reader, MAX_REQUEST_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("empty HTTP request"))?;
    total += first_bytes.len();
    let first_clean =
        strip_http_line_ending(&first_bytes, true).ok_or_else(|| anyhow!("invalid line ending"))?;
    let first_str =
        std::str::from_utf8(first_clean).map_err(|_| anyhow!("non-utf8 request line"))?;

    let mut parts = first_str.split(' ');
    let method = parts
        .next()
        .filter(|m| is_http_token(m))
        .ok_or_else(|| anyhow!("invalid HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .filter(|t| t.starts_with('/') && !t.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .ok_or_else(|| anyhow!("invalid HTTP target"))?
        .to_string();
    let version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or_else(|| anyhow!("invalid HTTP version"))?;
    if parts.next().is_some() {
        bail!("extra tokens in HTTP request line ({version})");
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_count = 0usize;
    let mut transfer_chunked = false;
    let mut saw_transfer_encoding = false;
    let mut content_length: Option<u64> = None;

    loop {
        let budget = MAX_HTTP_HEADER_BYTES.saturating_sub(total);
        if budget == 0 {
            bail!("HTTP headers exceed limit");
        }
        let line_bytes = read_bounded_line(reader, budget)
            .await?
            .ok_or_else(|| anyhow!("unexpected EOF in HTTP headers"))?;
        total += line_bytes.len();
        let clean = strip_http_line_ending(&line_bytes, true)
            .ok_or_else(|| anyhow!("invalid header line ending"))?;
        if clean.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_COUNT {
            bail!("too many HTTP headers");
        }
        let line_str = std::str::from_utf8(clean).map_err(|_| anyhow!("non-utf8 header"))?;
        let Some((name, raw_val)) = line_str.split_once(':') else {
            bail!("malformed header line");
        };
        // RFC 9112 Section 5.1: no whitespace is allowed between the field name and colon.
        if !is_http_token(name) {
            bail!("invalid HTTP header field name");
        }
        let v = raw_val.trim_matches([' ', '\t']);
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            bail!("invalid control byte in HTTP header value");
        }

        if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding {
                bail!("duplicate Transfer-Encoding");
            }
            saw_transfer_encoding = true;
            if v.eq_ignore_ascii_case("chunked") {
                transfer_chunked = true;
            } else {
                bail!("unsupported Transfer-Encoding: {v}");
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                bail!("duplicate Content-Length");
            }
            let parsed = parse_ascii_u64(v).ok_or_else(|| anyhow!("invalid Content-Length"))?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            headers
                .entry("x-forwarded-for".to_string())
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(v);
                })
                .or_insert_with(|| v.to_string());
        } else if name.eq_ignore_ascii_case("cf-connecting-ip") {
            headers
                .entry("cf-connecting-ip".to_string())
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(v);
                })
                .or_insert_with(|| v.to_string());
        }
    }

    if transfer_chunked && version == "HTTP/1.0" {
        bail!("Transfer-Encoding forbidden in HTTP/1.0");
    }
    if transfer_chunked && content_length.is_some() {
        bail!("conflicting Transfer-Encoding and Content-Length");
    }

    Ok(Http1Head {
        method,
        target,
        headers,
        transfer_chunked,
        content_length,
    })
}

enum BodyFraming {
    Chunked {
        remaining: usize,
        need_crlf: bool,
        crlf_buf: [u8; 2],
        crlf_len: u8,
        line_buf: Vec<u8>,
        in_trailers: bool,
        trailer_lines: usize,
        trailer_bytes: usize,
    },
    Fixed(u64),
    RawUntilEof,
}

struct HttpBodyReader {
    framing: BodyFraming,
    eof: bool,
}

/// Cancel-safe bounded line reader storing partial bytes in `buf` so dropping the future
/// on timeout never loses already-consumed input bytes.
async fn read_bounded_line_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(std::mem::take(buf)));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                bail!("line exceeds safety cap");
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(std::mem::take(buf)));
        }
        if buf.len() + avail.len() > max_bytes {
            bail!("line exceeds safety cap");
        }
        let n = avail.len();
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
}

impl HttpBodyReader {
    fn new(chunked: bool, content_length: Option<u64>, allow_unframed_stream: bool) -> Self {
        let framing = if chunked {
            BodyFraming::Chunked {
                remaining: 0,
                need_crlf: false,
                crlf_buf: [0u8; 2],
                crlf_len: 0,
                line_buf: Vec::new(),
                in_trailers: false,
                trailer_lines: 0,
                trailer_bytes: 0,
            }
        } else if let Some(cl) = content_length {
            BodyFraming::Fixed(cl)
        } else if allow_unframed_stream {
            BodyFraming::RawUntilEof
        } else {
            BodyFraming::Fixed(0)
        };
        Self {
            framing,
            eof: false,
        }
    }

    async fn read_chunk<R: AsyncBufRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>> {
        if self.eof {
            return Ok(None);
        }
        match &mut self.framing {
            BodyFraming::Chunked {
                remaining,
                need_crlf,
                crlf_buf,
                crlf_len,
                line_buf,
                in_trailers,
                trailer_lines,
                trailer_bytes,
            } => {
                if *in_trailers {
                    loop {
                        let budget = MAX_TRAILER_BYTES.saturating_sub(*trailer_bytes);
                        if budget == 0 {
                            bail!("chunk trailers exceed byte limit");
                        }
                        let tr = read_bounded_line_into(reader, line_buf, budget)
                            .await?
                            .ok_or_else(|| anyhow!("unexpected EOF in chunk trailers"))?;
                        *trailer_bytes += tr.len();
                        let tr_clean = strip_http_line_ending(&tr, true)
                            .ok_or_else(|| anyhow!("chunk trailer missing CRLF"))?;
                        if tr_clean.is_empty() {
                            break;
                        }
                        *trailer_lines += 1;
                        if *trailer_lines > MAX_TRAILER_LINES {
                            bail!("chunk trailers exceed line limit");
                        }
                    }
                    *in_trailers = false;
                    self.eof = true;
                    return Ok(None);
                }
                if *need_crlf {
                    while (*crlf_len as usize) < 2 {
                        let avail = reader.fill_buf().await?;
                        if avail.is_empty() {
                            bail!("unexpected EOF reading CRLF after chunk payload");
                        }
                        let need = 2 - (*crlf_len as usize);
                        let take = need.min(avail.len());
                        crlf_buf[*crlf_len as usize..*crlf_len as usize + take]
                            .copy_from_slice(&avail[..take]);
                        *crlf_len += take as u8;
                        reader.consume(take);
                    }
                    let got = *crlf_buf;
                    *crlf_len = 0;
                    if got != *b"\r\n" {
                        bail!("missing CRLF after chunk payload");
                    }
                    *need_crlf = false;
                }
                if *remaining == 0 {
                    let size_bytes = read_bounded_line_into(reader, line_buf, MAX_CHUNK_LINE_BYTES)
                        .await?
                        .ok_or_else(|| anyhow!("unexpected EOF reading chunk size"))?;
                    let size_clean = strip_http_line_ending(&size_bytes, true)
                        .ok_or_else(|| anyhow!("chunk size line missing CRLF"))?;
                    let size_str = std::str::from_utf8(size_clean)
                        .map_err(|_| anyhow!("non-utf8 chunk size"))?;
                    let before_ext = size_str.split(';').next().unwrap_or("");
                    let hex_part = before_ext.trim_end_matches([' ', '\t']);
                    let size = parse_ascii_hex_usize(hex_part)
                        .ok_or_else(|| anyhow!("invalid chunk size: {hex_part}"))?;
                    if size == 0 {
                        *in_trailers = true;
                        loop {
                            let budget = MAX_TRAILER_BYTES.saturating_sub(*trailer_bytes);
                            if budget == 0 {
                                bail!("chunk trailers exceed byte limit");
                            }
                            let tr = read_bounded_line_into(reader, line_buf, budget)
                                .await?
                                .ok_or_else(|| anyhow!("unexpected EOF in chunk trailers"))?;
                            *trailer_bytes += tr.len();
                            let tr_clean = strip_http_line_ending(&tr, true)
                                .ok_or_else(|| anyhow!("chunk trailer missing CRLF"))?;
                            if tr_clean.is_empty() {
                                break;
                            }
                            *trailer_lines += 1;
                            if *trailer_lines > MAX_TRAILER_LINES {
                                bail!("chunk trailers exceed line limit");
                            }
                        }
                        *in_trailers = false;
                        self.eof = true;
                        return Ok(None);
                    }
                    if size > MAX_SINGLE_CHUNK_BYTES {
                        bail!("chunk size exceeds safety cap");
                    }
                    *remaining = size;
                }

                let want = (*remaining).min(RELAY_CHUNK_SIZE);
                let mut data = vec![0u8; want];
                let n = reader.read(&mut data).await?;
                if n == 0 {
                    bail!("unexpected EOF inside chunk payload");
                }
                data.truncate(n);
                *remaining -= n;
                if *remaining == 0 {
                    *need_crlf = true;
                }
                Ok(Some(data))
            }
            BodyFraming::Fixed(rem) => {
                if *rem == 0 {
                    self.eof = true;
                    return Ok(None);
                }
                let want = (*rem).min(RELAY_CHUNK_SIZE as u64) as usize;
                let mut buf = vec![0u8; want];
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    bail!("unexpected EOF inside Content-Length body");
                }
                buf.truncate(n);
                *rem -= n as u64;
                Ok(Some(buf))
            }
            BodyFraming::RawUntilEof => {
                let mut buf = vec![0u8; RELAY_CHUNK_SIZE];
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    self.eof = true;
                    return Ok(None);
                }
                buf.truncate(n);
                Ok(Some(buf))
            }
        }
    }
}

fn normalize_prefixes(prefixes: &mut Vec<String>) {
    if prefixes.is_empty() {
        prefixes.push("/xhttp/".to_string());
        return;
    }
    for p in prefixes.iter_mut() {
        let mut s = p.trim().to_string();
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        if !s.ends_with('/') {
            s.push('/');
        }
        *p = s;
    }
}

fn match_prefix<'a>(path: &'a str, prefixes: &[String]) -> Option<&'a str> {
    for p in prefixes {
        if let Some(rest) = path.strip_prefix(p.as_str()) {
            return Some(rest);
        }
        let no_slash = p.trim_end_matches('/');
        if !no_slash.is_empty() && path == no_slash {
            return Some("");
        }
    }
    None
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[IpAddr]) -> bool {
    let canon = canonical_ip(ip);
    trusted_proxies.iter().any(|&p| canonical_ip(p) == canon)
}

fn resolve_client_ip(
    peer_ip: IpAddr,
    headers: &HashMap<String, String>,
    trusted_proxies: &[IpAddr],
    trust_cf_connecting_ip: bool,
) -> String {
    let canon_peer = canonical_ip(peer_ip);
    if is_trusted_proxy(canon_peer, trusted_proxies) {
        if trust_cf_connecting_ip
            && let Some(cf) = headers.get("cf-connecting-ip")
            && !cf.contains(',')
            && let Some(ip) = parse_client_ip(cf)
        {
            return canonical_ip(ip).to_string();
        }
        if let Some(xff) = headers.get("x-forwarded-for") {
            // Walk right-to-left skipping trusted reverse proxies; select the rightmost untrusted valid IP.
            for part in xff.rsplit(',') {
                let Some(ip) = parse_client_ip(part) else {
                    break;
                };
                let cip = canonical_ip(ip);
                if !is_trusted_proxy(cip, trusted_proxies) {
                    return cip.to_string();
                }
            }
        }
    }
    canon_peer.to_string()
}

async fn write_http_status<W: AsyncRead + AsyncWrite + Unpin>(
    w: &mut W,
    code: u16,
    reason: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await?;
    let _ = w.shutdown().await;
    let mut drain = [0u8; 2048];
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    for _ in 0..8 {
        let mut rbuf = tokio::io::ReadBuf::new(&mut drain);
        match std::pin::Pin::new(&mut *w).poll_read(&mut cx, &mut rbuf) {
            std::task::Poll::Ready(Ok(())) if !rbuf.filled().is_empty() => {}
            _ => break,
        }
    }
    Ok(())
}

async fn write_xhttp_stream_headers<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    let pad = "X".repeat(200);
    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Transfer-Encoding: chunked\r\n\
         Cache-Control: no-store, no-cache, must-revalidate, max-age=0\r\n\
         Pragma: no-cache\r\n\
         X-Accel-Buffering: no\r\n\
         X-Padding: {pad}\r\n\
         Connection: close\r\n\r\n"
    );
    w.write_all(hdr.as_bytes()).await
}

async fn write_http_chunk<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut hdr_buf = [0u8; 20];
    let mut cur = io::Cursor::new(&mut hdr_buf[..]);
    io::Write::write_fmt(&mut cur, format_args!("{:x}\r\n", data.len()))?;
    let hdr_len = cur.position() as usize;
    write_all_vectored(w, &[&hdr_buf[..hdr_len], data, b"\r\n"]).await
}

async fn write_vless_udp_http_chunk<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> io::Result<()> {
    let mut hdr_buf = [0u8; 20];
    let mut cur = io::Cursor::new(&mut hdr_buf[..]);
    io::Write::write_fmt(&mut cur, format_args!("{:x}\r\n", 2 + data.len()))?;
    let hdr_len = cur.position() as usize;
    let len_be = (data.len() as u16).to_be_bytes();
    write_all_vectored(w, &[&hdr_buf[..hdr_len], &len_be, data, b"\r\n"]).await
}

async fn write_http_chunk_end<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    w.write_all(b"0\r\n\r\n").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::DEFAULT_EVICT_COOLDOWN;
    use awgm_proto::{BoxFuture, PacketStream, ProxyStream};
    use tokio::io::AsyncBufReadExt;
    use tokio::net::{TcpStream, UdpSocket};

    struct LoopbackOutbound;
    impl Outbound for LoopbackOutbound {
        fn tag(&self) -> &str {
            "direct"
        }
        fn kind(&self) -> &'static str {
            "direct"
        }
        fn supports_udp(&self) -> bool {
            true
        }
        fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            let addr = target.to_host_port();
            Box::pin(async move {
                let s = TcpStream::connect(&addr).await?;
                Ok(Box::new(s) as ProxyStream)
            })
        }
        fn dial_udp<'a>(
            &'a self,
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await?;
                Ok(Box::new(LoopbackUdp(sock)) as Box<dyn PacketStream>)
            })
        }
    }

    struct LoopbackUdp(UdpSocket);
    impl PacketStream for LoopbackUdp {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            let addr = target.to_host_port();
            Box::pin(async move { self.0.send_to(data, addr).await })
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

    fn encode_vless_req(cmd: u8, uuid: Uuid, ip: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x00); // version 0
        out.extend_from_slice(uuid.as_bytes());
        out.push(0x00); // addons len 0
        out.push(cmd);
        out.extend_from_slice(&port.to_be_bytes());
        out.push(VLESS_ADDR_IPV4);
        out.extend_from_slice(&ip.octets());
        out.extend_from_slice(payload);
        out
    }

    fn encode_vless_tcp_req(uuid: Uuid, ip: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
        encode_vless_req(VLESS_CMD_TCP, uuid, ip, port, payload)
    }

    async fn spawn_echo_server() -> SocketAddr {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = lis.accept().await {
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
        addr
    }

    async fn spawn_udp_echo_server() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    #[test]
    fn parse_vless_header_valid_and_rejects_addons_bad_uuid_and_port_zero() {
        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let u2 = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let clients = vec![VlessClientSpec {
            uuid: u1,
            max_ips: 2,
        }];

        let valid = encode_vless_tcp_req(u1, Ipv4Addr::new(1, 1, 1, 1), 443, b"hi");
        let parsed = parse_vless_header(&valid, &clients).unwrap();
        assert_eq!(parsed.client_uuid, u1);
        assert_eq!(parsed.command, VLESS_CMD_TCP);
        assert_eq!(parsed.target.to_host_port(), "1.1.1.1:443");
        assert_eq!(&valid[parsed.header_len..], b"hi");

        let bad_uuid = encode_vless_tcp_req(u2, Ipv4Addr::new(1, 1, 1, 1), 443, b"");
        assert_eq!(
            parse_vless_header(&bad_uuid, &clients).unwrap_err(),
            VlessParseError::Unauthorized
        );

        let mut with_addons = valid.clone();
        with_addons[17] = 4;
        assert_eq!(
            parse_vless_header(&with_addons, &clients).unwrap_err(),
            VlessParseError::InvalidHeader
        );

        let port_zero = encode_vless_tcp_req(u1, Ipv4Addr::new(1, 1, 1, 1), 0, b"");
        assert_eq!(
            parse_vless_header(&port_zero, &clients).unwrap_err(),
            VlessParseError::InvalidHeader
        );
    }

    #[test]
    fn post_dns_acl_select_validated_targets_fails_closed_and_keeps_dual_stack() {
        let strict = DestinationAcl {
            allow_private: false,
            allow_fakeip: false,
        };
        let pub_v4: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let pub_v6: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let priv_sa: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let rfc1918_sa: SocketAddr = "192.168.90.1:443".parse().unwrap();

        // Dual-stack public answers retain both families with IPv4 prioritized for IPv4-only routers
        assert_eq!(
            select_validated_targets([pub_v6, pub_v4], strict).unwrap(),
            vec![TargetAddr::Ip(pub_v4), TargetAddr::Ip(pub_v6)]
        );
        assert_eq!(
            select_validated_targets([priv_sa], strict).unwrap_err(),
            ResolveAclError::Blocked
        );
        // Mixed public + private answers must fail closed
        assert_eq!(
            select_validated_targets([pub_v4, rfc1918_sa], strict).unwrap_err(),
            ResolveAclError::Blocked
        );
        assert_eq!(
            select_validated_targets(Vec::<SocketAddr>::new(), strict).unwrap_err(),
            ResolveAclError::ResolveFailed
        );
    }

    #[test]
    fn resolve_client_ip_dual_stack_rightmost_xff_and_cf_opt_in() {
        let trusted = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let dual_stack_peer: IpAddr = "::ffff:127.0.0.1".parse().unwrap();

        let mut hdrs = HashMap::new();
        hdrs.insert("cf-connecting-ip".to_string(), "198.51.100.99".to_string());
        hdrs.insert(
            "x-forwarded-for".to_string(),
            "203.0.113.1, 198.51.100.44, 10.0.0.2".to_string(),
        );

        // Default trust_cf_connecting_ip=false: must ignore CF-Connecting-IP and pick rightmost untrusted XFF
        assert_eq!(
            resolve_client_ip(dual_stack_peer, &hdrs, &trusted, false),
            "198.51.100.44"
        );
        // Opt-in trust_cf_connecting_ip=true: honors valid single CF-Connecting-IP
        assert_eq!(
            resolve_client_ip(dual_stack_peer, &hdrs, &trusted, true),
            "198.51.100.99"
        );
        // Untrusted peer cannot spoof headers at all
        let untrusted_peer: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(
            resolve_client_ip(untrusted_peer, &hdrs, &trusted, true),
            "203.0.113.77"
        );
        // Malformed XFF garbage falls back to canonical peer IP
        let mut bad_hdrs = HashMap::new();
        bad_hdrs.insert("x-forwarded-for".to_string(), "not-an-ip".to_string());
        assert_eq!(
            resolve_client_ip(dual_stack_peer, &bad_hdrs, &trusted, false),
            "127.0.0.1"
        );
    }

    #[tokio::test]
    async fn strict_http1_and_chunked_parser_rejects_malformed_inputs() {
        // Whitespace before colon in header name
        let bad_name = b"POST /xhttp/ HTTP/1.1\r\nContent-Length : 5\r\n\r\n";
        let mut br = BufReader::new(&bad_name[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());

        // Leading `+` in Content-Length
        let plus_cl = b"POST /xhttp/ HTTP/1.1\r\nContent-Length: +5\r\n\r\n";
        let mut br = BufReader::new(&plus_cl[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());

        // Duplicate Transfer-Encoding
        let dup_te = b"POST /xhttp/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut br = BufReader::new(&dup_te[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());

        // Chunked missing CRLF after payload
        let bad_chunk_crlf = b"3\r\nabcXX0\r\n\r\n";
        let mut br = BufReader::new(&bad_chunk_crlf[..]);
        let mut reader = HttpBodyReader::new(true, None, true);
        assert_eq!(reader.read_chunk(&mut br).await.unwrap().unwrap(), b"abc");
        assert!(reader.read_chunk(&mut br).await.is_err());

        // Chunked leading `+` in chunk size
        let plus_chunk = b"+3\r\nabc\r\n0\r\n\r\n";
        let mut br = BufReader::new(&plus_chunk[..]);
        let mut reader = HttpBodyReader::new(true, None, true);
        assert!(reader.read_chunk(&mut br).await.is_err());

        // Bare LF line terminator rejected (strict CRLF)
        let bare_lf = b"POST /xhttp/ HTTP/1.1\nHost: srv\r\n\r\n";
        let mut br = BufReader::new(&bare_lf[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());

        // Transfer-Encoding: chunked forbidden on HTTP/1.0
        let te_http10 = b"POST /xhttp/ HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
        let mut br = BufReader::new(&te_http10[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());

        // packet-up POST without CL or TE yields immediate EOF (0 bytes, no stall)
        let empty = b"";
        let mut br = BufReader::new(&empty[..]);
        let mut reader = HttpBodyReader::new(false, None, false);
        assert!(reader.read_chunk(&mut br).await.unwrap().is_none());

        // R6-M1 regression: arbitrary padding headers are validated without being retained in `req.headers`
        let pad = "P".repeat(4096);
        let with_pad = format!(
            "POST /xhttp/ HTTP/1.1\r\nHost: srv\r\nReferer: https://example.com/{pad}\r\nX-Padding: {pad}\r\nX-Forwarded-For: 198.51.100.7\r\nCF-Connecting-IP: 203.0.113.9\r\n\r\n"
        );
        let mut br = BufReader::new(with_pad.as_bytes());
        let head = parse_http1_request_head(&mut br).await.unwrap();
        assert_eq!(head.headers.len(), 2);
        assert_eq!(
            head.headers.get("x-forwarded-for").map(String::as_str),
            Some("198.51.100.7")
        );
        assert_eq!(
            head.headers.get("cf-connecting-ip").map(String::as_str),
            Some("203.0.113.9")
        );
        assert!(!head.headers.contains_key("x-padding"));
        assert!(!head.headers.contains_key("referer"));
        // Invalid control byte in an unretained header must still be rejected
        let bad_ctrl = b"POST /xhttp/ HTTP/1.1\r\nX-Padding: bad\x01val\r\n\r\n";
        let mut br = BufReader::new(&bad_ctrl[..]);
        assert!(parse_http1_request_head(&mut br).await.is_err());
    }

    #[tokio::test]
    async fn e2e_vless_xhttp_stream_one_acl_and_packet_up() {
        let echo_addr = spawn_echo_server().await;
        let echo_v4 = match echo_addr.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();

        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = VlessXhttpServer::new(
            Arc::new(LoopbackOutbound),
            Arc::clone(&guard),
            VlessXhttpConfig {
                path_prefixes: vec!["/xhttp/".to_string()],
                clients: vec![VlessClientSpec {
                    uuid: u1,
                    max_ips: 2,
                }],
                acl: DestinationAcl {
                    allow_private: true,
                    allow_fakeip: false,
                },
                trusted_proxies: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                trust_cf_connecting_ip: true,
                skip_dns_acl: false,
                resolve_opts: TargetResolveOptions::default(),
            },
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // 1. Stream-one POST roundtrip (fragmented chunked transfer to verify cancel-safety under C2)
        let vless_body = encode_vless_tcp_req(u1, echo_v4, echo_addr.port(), b"vless-");
        let mut s = TcpStream::connect(srv_addr).await.unwrap();
        let req = "POST /xhttp/ HTTP/1.1\r\nHost: srv\r\nCF-Connecting-IP: 203.0.113.10\r\nTransfer-Encoding: chunked\r\n\r\n";
        s.write_all(req.as_bytes()).await.unwrap();
        // Send first chunk (VLESS header + "vless-")
        let c1 = format!("{:x}\r\n", vless_body.len());
        s.write_all(c1.as_bytes()).await.unwrap();
        s.write_all(&vless_body).await.unwrap();
        s.write_all(b"\r\n").await.unwrap();
        s.flush().await.unwrap();

        // Read partial response while sending a fragmented second chunk ("rust-ok")
        let mut br = BufReader::new(s);
        let mut status_line = String::new();
        br.read_line(&mut status_line).await.unwrap();
        assert!(status_line.contains("200 OK"), "got: {status_line}");
        loop {
            let mut h = String::new();
            br.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
        }
        let mut chunk_reader = HttpBodyReader::new(true, None, true);
        let mut resp_data = Vec::new();
        while resp_data.len() < 2 + b"vless-".len() {
            let c = chunk_reader.read_chunk(&mut br).await.unwrap().unwrap();
            resp_data.extend_from_slice(&c);
        }
        // Fragmented chunk 2 sent 1 byte at a time across sleeps
        let frag = b"7\r\nrust-ok\r\n0\r\n\r\n";
        for b in frag {
            br.get_mut().write_all(&[*b]).await.unwrap();
            br.get_mut().flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        while resp_data.len() < 2 + b"vless-rust-ok".len() {
            let c = chunk_reader.read_chunk(&mut br).await.unwrap().unwrap();
            resp_data.extend_from_slice(&c);
        }
        assert_eq!(&resp_data[..2], &[0x00, 0x00]);
        assert_eq!(&resp_data[2..], b"vless-rust-ok");
        drop(br);

        // 2. Packet-up: POST-before-GET AND out-of-order seq=1 before seq=0 (H4/L5 regression)
        let seq1_payload = b"-part2";
        let mut p1 = TcpStream::connect(srv_addr).await.unwrap();
        let p1_req = format!(
            "POST /xhttp/sess42/1 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
            seq1_payload.len()
        );
        p1.write_all(p1_req.as_bytes()).await.unwrap();
        p1.write_all(seq1_payload).await.unwrap();
        let mut p1_resp = String::new();
        BufReader::new(p1).read_line(&mut p1_resp).await.unwrap();
        assert!(
            p1_resp.contains("200 OK"),
            "POST-before-GET seq=1 got: {p1_resp}"
        );

        let seq0_payload = encode_vless_tcp_req(u1, echo_v4, echo_addr.port(), b"part1");
        let mut p0 = TcpStream::connect(srv_addr).await.unwrap();
        let p0_req = format!(
            "POST /xhttp/sess42/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
            seq0_payload.len()
        );
        p0.write_all(p0_req.as_bytes()).await.unwrap();
        p0.write_all(&seq0_payload).await.unwrap();
        let mut p0_resp = String::new();
        BufReader::new(p0).read_line(&mut p0_resp).await.unwrap();
        assert!(
            p0_resp.contains("200 OK"),
            "POST-before-GET seq=0 got: {p0_resp}"
        );

        // Now open GET downlink AFTER both POSTs already arrived!
        let mut dl = TcpStream::connect(srv_addr).await.unwrap();
        dl.write_all(
            b"GET /xhttp/sess42 HTTP/1.1\r\nHost: srv\r\nX-Forwarded-For: 1.2.3.4, 198.51.100.22\r\n\r\n",
        )
        .await
        .unwrap();
        let mut dl_br = BufReader::new(dl);
        let mut dl_status = String::new();
        dl_br.read_line(&mut dl_status).await.unwrap();
        assert!(dl_status.contains("200 OK"), "downlink got: {dl_status}");
        loop {
            let mut h = String::new();
            dl_br.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
        }

        let mut dl_reader = HttpBodyReader::new(true, None, true);
        let mut dl_data = Vec::new();
        while dl_data.len() < 2 + b"part1-part2".len() {
            let c = dl_reader.read_chunk(&mut dl_br).await.unwrap().unwrap();
            dl_data.extend_from_slice(&c);
        }
        assert_eq!(&dl_data[..2], &[0x00, 0x00]);
        assert_eq!(&dl_data[2..], b"part1-part2");

        let snaps = guard.snapshot_stats();
        assert_eq!(snaps.len(), 1);
        assert_eq!(
            snaps[0].up_bytes,
            (b"vless-rust-ok".len() + b"part1-part2".len()) as u64
        );
        assert_eq!(
            snaps[0].down_bytes,
            (b"vless-rust-ok".len() + b"part1-part2".len()) as u64
        );
        // Rightmost untrusted XFF IP must be selected (not spoofed leftmost 1.2.3.4)
        assert_eq!(snaps[0].active_ips, vec!["198.51.100.22"]);

        // Closing GET downlink must immediately terminate the established session and release the lease (L5)
        drop(dl_br);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(guard.snapshot_stats()[0].active_conns, 0);

        // 3. Reload with strict ACL blocks loopback with 403
        server.reload_config(VlessXhttpConfig {
            path_prefixes: vec!["/xhttp/".to_string()],
            clients: vec![VlessClientSpec {
                uuid: u1,
                max_ips: 2,
            }],
            acl: DestinationAcl {
                allow_private: false,
                allow_fakeip: false,
            },
            trusted_proxies: vec![],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            resolve_opts: TargetResolveOptions::default(),
        });
        let mut s_acl = TcpStream::connect(srv_addr).await.unwrap();
        let acl_req = format!(
            "POST /xhttp/ HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
            vless_body.len()
        );
        s_acl.write_all(acl_req.as_bytes()).await.unwrap();
        s_acl.write_all(&vless_body).await.unwrap();
        let mut acl_status = String::new();
        BufReader::new(s_acl)
            .read_line(&mut acl_status)
            .await
            .unwrap();
        assert!(
            acl_status.contains("403 Forbidden"),
            "expected 403, got: {acl_status}"
        );

        shutdown.cancel();
    }

    #[tokio::test]
    async fn e2e_vless_udp_stream_one_finite_body_receives_reply() {
        let udp_echo = spawn_udp_echo_server().await;
        let udp_v4 = match udp_echo.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = VlessXhttpServer::new(
            Arc::new(LoopbackOutbound),
            Arc::clone(&guard),
            VlessXhttpConfig {
                path_prefixes: vec!["/xhttp/".to_string()],
                clients: vec![VlessClientSpec {
                    uuid: u1,
                    max_ips: 2,
                }],
                acl: DestinationAcl {
                    allow_private: true,
                    allow_fakeip: false,
                },
                ..Default::default()
            },
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // Finite Content-Length POST carrying a single VLESS UDP framed datagram (M3 regression)
        let mut udp_frame = Vec::new();
        udp_frame.extend_from_slice(&(b"dns-ping".len() as u16).to_be_bytes());
        udp_frame.extend_from_slice(b"dns-ping");
        let vless_body = encode_vless_req(VLESS_CMD_UDP, u1, udp_v4, udp_echo.port(), &udp_frame);

        let mut s = TcpStream::connect(srv_addr).await.unwrap();
        let req = format!(
            "POST /xhttp/ HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
            vless_body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(&vless_body).await.unwrap();
        s.flush().await.unwrap();

        let mut br = BufReader::new(s);
        let mut status = String::new();
        br.read_line(&mut status).await.unwrap();
        assert!(status.contains("200 OK"), "got: {status}");
        loop {
            let mut h = String::new();
            br.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
        }
        let mut cr = HttpBodyReader::new(true, None, true);
        let mut out = Vec::new();
        while out.len() < 2 + 2 + b"dns-ping".len() {
            let c = cr.read_chunk(&mut br).await.unwrap().unwrap();
            out.extend_from_slice(&c);
        }
        assert_eq!(&out[..2], &[0x00, 0x00]);
        let rlen = u16::from_be_bytes([out[2], out[3]]) as usize;
        assert_eq!(rlen, b"dns-ping".len());
        assert_eq!(&out[4..4 + rlen], b"dns-ping");

        // R4-H1 regression: closing client TCP after receiving reply must immediately release lease/FD (<200ms, not 30s).
        drop(br);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            guard.snapshot_stats()[0].active_conns,
            0,
            "stream-one finite-body UDP must release lease immediately on client close"
        );

        shutdown.cancel();
    }

    #[tokio::test]
    async fn packet_up_rejects_unbounded_zero_byte_pending_spam() {
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = VlessXhttpServer::new(
            Arc::new(LoopbackOutbound),
            guard,
            VlessXhttpConfig::default(),
        );
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // Open downlink so session exists
        let mut dl = TcpStream::connect(srv_addr).await.unwrap();
        dl.write_all(b"GET /xhttp/spam1 HTTP/1.1\r\nHost: srv\r\n\r\n")
            .await
            .unwrap();
        let mut dl_br = BufReader::new(dl);
        let mut status = String::new();
        dl_br.read_line(&mut status).await.unwrap();
        assert!(status.contains("200 OK"));

        // Spam out-of-order 0-byte POSTs (seq 1..=70); must hit pending/window cap (503 or 400)
        let mut rejected = false;
        for seq in 1..=70u64 {
            let mut p = TcpStream::connect(srv_addr).await.unwrap();
            let req = format!(
                "POST /xhttp/spam1/{seq} HTTP/1.1\r\nHost: srv\r\nContent-Length: 0\r\n\r\n"
            );
            p.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            BufReader::new(p).read_line(&mut resp).await.unwrap();
            if resp.contains("503") || resp.contains("400") {
                rejected = true;
                break;
            }
        }
        assert!(rejected, "0-byte out-of-order POST spam must be bounded");
        shutdown.cancel();
    }

    #[test]
    fn vless_domain_rejects_control_chars_and_session_table_is_aba_safe() {
        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let clients = vec![VlessClientSpec {
            uuid: u1,
            max_ips: 2,
        }];
        let mut bad = Vec::new();
        bad.push(0x00);
        bad.extend_from_slice(u1.as_bytes());
        bad.push(0x00);
        bad.push(VLESS_CMD_TCP);
        bad.extend_from_slice(&443u16.to_be_bytes());
        bad.push(VLESS_ADDR_DOMAIN);
        let dom = b"example.com\r\n";
        bad.push(dom.len() as u8);
        bad.extend_from_slice(dom);
        assert_eq!(
            parse_vless_header(&bad, &clients).unwrap_err(),
            VlessParseError::InvalidHeader
        );

        // ABA regression: removing stale gen_id after sid reuse must not destroy the newer session.
        let mut tbl = SessionTable::default();
        let g1 = tbl.alloc_gen();
        tbl.sessions
            .insert("dup".to_string(), PacketUpSession::new(g1, true));
        let g2 = tbl.alloc_gen();
        tbl.sessions
            .insert("dup".to_string(), PacketUpSession::new(g2, true));
        tbl.remove_if_gen("dup", g1);
        assert_eq!(tbl.sessions.get("dup").unwrap().gen_id, g2);
        tbl.remove_if_gen("dup", g2);
        assert!(!tbl.sessions.contains_key("dup"));
    }

    #[tokio::test]
    async fn e2e_packet_up_udp_preauth_cap_and_half_close_idle_timeout() {
        let udp_echo = spawn_udp_echo_server().await;
        let udp_v4 = match udp_echo.ip() {
            IpAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let server = VlessXhttpServer::new(
            Arc::new(LoopbackOutbound),
            Arc::clone(&guard),
            VlessXhttpConfig {
                path_prefixes: vec!["/xhttp/".to_string()],
                clients: vec![VlessClientSpec {
                    uuid: u1,
                    max_ips: 2,
                }],
                acl: DestinationAcl {
                    allow_private: true,
                    allow_fakeip: false,
                },
                ..Default::default()
            },
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let srv_run = Arc::clone(&server);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd).await;
        });

        // 1. Pre-auth POST with Content-Length > 8 KiB must be rejected BEFORE reading body (503).
        let mut big = TcpStream::connect(srv_addr).await.unwrap();
        big.write_all(
            b"POST /xhttp/prebig/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: 16384\r\n\r\n",
        )
        .await
        .unwrap();
        let mut big_resp = String::new();
        timeout(
            Duration::from_secs(1),
            BufReader::new(big).read_line(&mut big_resp),
        )
        .await
        .expect("oversized pre-auth POST must reject immediately without waiting for body")
        .unwrap();
        assert!(big_resp.contains("503"), "expected 503, got: {big_resp}");

        // 2. Packet-up UDP roundtrip (L8 fix).
        let mut udp_frame = Vec::new();
        udp_frame.extend_from_slice(&(b"pkt-udp-ok".len() as u16).to_be_bytes());
        udp_frame.extend_from_slice(b"pkt-udp-ok");
        let seq0 = encode_vless_req(VLESS_CMD_UDP, u1, udp_v4, udp_echo.port(), &udp_frame);

        let mut p0 = TcpStream::connect(srv_addr).await.unwrap();
        let p0_req = format!(
            "POST /xhttp/udpsess/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
            seq0.len()
        );
        p0.write_all(p0_req.as_bytes()).await.unwrap();
        p0.write_all(&seq0).await.unwrap();
        let mut p0_resp = String::new();
        BufReader::new(p0).read_line(&mut p0_resp).await.unwrap();
        assert!(p0_resp.contains("200 OK"), "got: {p0_resp}");

        let mut dl = TcpStream::connect(srv_addr).await.unwrap();
        dl.write_all(b"GET /xhttp/udpsess HTTP/1.1\r\nHost: srv\r\n\r\n")
            .await
            .unwrap();
        let mut dl_br = BufReader::new(dl);
        let mut st = String::new();
        dl_br.read_line(&mut st).await.unwrap();
        assert!(st.contains("200 OK"), "got: {st}");
        loop {
            let mut h = String::new();
            dl_br.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
        }
        let mut cr = HttpBodyReader::new(true, None, true);
        let mut out = Vec::new();
        while out.len() < 2 + 2 + b"pkt-udp-ok".len() {
            let c = cr.read_chunk(&mut dl_br).await.unwrap().unwrap();
            out.extend_from_slice(&c);
        }
        assert_eq!(&out[..2], &[0x00, 0x00]);
        let rlen = u16::from_be_bytes([out[2], out[3]]) as usize;
        assert_eq!(&out[4..4 + rlen], b"pkt-udp-ok");
        drop(dl_br);

        // 3. Half-close idle timeout in relay_stream_one_tcp wakes u2c even when upstream stays silent.
        let (mut c_end, c_srv) = tokio::io::duplex(256);
        let (_up_silent, up_srv) = tokio::io::duplex(256);
        let (c_rd, mut c_wr) = tokio::io::split(c_srv);
        let (mut up_rd, mut up_wr) = tokio::io::split(up_srv);
        let lease = guard
            .acquire(
                &u1.hyphenated().to_string(),
                "198.51.100.7",
                ConnKind::Direct,
            )
            .unwrap();
        let stop = CancellationToken::new();
        c_end.shutdown().await.unwrap();
        let body_reader = HttpBodyReader::new(false, Some(0), true);

        let res = timeout(
            Duration::from_secs(1),
            relay_stream_one_tcp(
                BufReader::new(c_rd),
                &mut c_wr,
                body_reader,
                &mut up_rd,
                &mut up_wr,
                &lease,
                stop,
                Duration::from_millis(40),
                Duration::from_secs(5),
            ),
        )
        .await;
        assert!(
            res.is_ok(),
            "stream-one half-close idle timeout must terminate promptly on silent upstream"
        );
        drop(lease);

        // 3b. R4-M1 regression: bidirectional idle timeout terminates silent TCP relay without client EOF.
        let (_c_silent, c_srv2) = tokio::io::duplex(256);
        let (_up_silent2, up_srv2) = tokio::io::duplex(256);
        let (c_rd2, mut c_wr2) = tokio::io::split(c_srv2);
        let (mut up_rd2, mut up_wr2) = tokio::io::split(up_srv2);
        let lease2 = guard
            .acquire(
                &u1.hyphenated().to_string(),
                "198.51.100.8",
                ConnKind::Direct,
            )
            .unwrap();
        let stop2 = CancellationToken::new();
        let body_reader2 = HttpBodyReader::new(true, None, true);
        let idle_res = timeout(
            Duration::from_secs(1),
            relay_stream_one_tcp(
                BufReader::new(c_rd2),
                &mut c_wr2,
                body_reader2,
                &mut up_rd2,
                &mut up_wr2,
                &lease2,
                stop2,
                Duration::from_secs(5),
                Duration::from_millis(40),
            ),
        )
        .await;
        assert!(
            idle_res.is_ok(),
            "bidirectional idle timeout must terminate zombie stream-one TCP relay"
        );
        drop(lease2);

        // 4. R3-1 regression: unauthenticated POST-before-GET spam (empty & bad UUID) cannot exhaust pre-auth slots,
        // and >40 new POST-before-GET sessions evict oldest pre-auth instead of DoSing new GET downlinks.
        for i in 0..80u32 {
            let mut p = TcpStream::connect(srv_addr).await.unwrap();
            let req =
                format!("POST /xhttp/z{i}/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: 0\r\n\r\n");
            p.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            BufReader::new(p).read_line(&mut resp).await.unwrap();
            assert!(
                resp.contains("400"),
                "empty new POST must return 400, got: {resp}"
            );
        }
        for i in 0..45u32 {
            let mut p = TcpStream::connect(srv_addr).await.unwrap();
            let req = format!(
                "POST /xhttp/p{i}/1 HTTP/1.1\r\nHost: srv\r\nContent-Length: 4\r\n\r\nabcd"
            );
            p.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            BufReader::new(p).read_line(&mut resp).await.unwrap();
            assert!(
                resp.contains("200"),
                "post-only eviction should accept new pre-auth POST, got: {resp}"
            );
        }
        // Legitimate GET downlink must still succeed with 200 OK!
        let mut dl_ok = TcpStream::connect(srv_addr).await.unwrap();
        dl_ok
            .write_all(b"GET /xhttp/legit_after_spam HTTP/1.1\r\nHost: srv\r\n\r\n")
            .await
            .unwrap();
        let mut dl_ok_st = String::new();
        BufReader::new(dl_ok)
            .read_line(&mut dl_ok_st)
            .await
            .unwrap();
        assert!(
            dl_ok_st.contains("200 OK"),
            "legitimate GET must not be DoSed by pre-auth spam, got: {dl_ok_st}"
        );

        // 5. R3-2 regression: >128 KiB coalesced UDP POST body over authenticated packet-up must succeed!
        let mut dl_big = TcpStream::connect(srv_addr).await.unwrap();
        dl_big
            .write_all(b"GET /xhttp/udpbig HTTP/1.1\r\nHost: srv\r\n\r\n")
            .await
            .unwrap();
        let mut dl_big_br = BufReader::new(dl_big);
        let mut big_st = String::new();
        dl_big_br.read_line(&mut big_st).await.unwrap();
        assert!(big_st.contains("200 OK"));
        loop {
            let mut h = String::new();
            dl_big_br.read_line(&mut h).await.unwrap();
            if h.trim().is_empty() {
                break;
            }
        }
        // seq=0 authenticates UDP session
        let init_udp = encode_vless_req(VLESS_CMD_UDP, u1, udp_v4, udp_echo.port(), &[]);
        let mut p_init = TcpStream::connect(srv_addr).await.unwrap();
        p_init
            .write_all(
                format!(
                    "POST /xhttp/udpbig/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                    init_udp.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        p_init.write_all(&init_udp).await.unwrap();
        let mut p_init_r = String::new();
        BufReader::new(p_init)
            .read_line(&mut p_init_r)
            .await
            .unwrap();
        assert!(p_init_r.contains("200 OK"));

        // Wait for [0x00, 0x00] response confirming session is promoted to authenticated
        let mut cr_big = HttpBodyReader::new(true, None, true);
        let mut vless_hdr = Vec::new();
        while vless_hdr.len() < 2 {
            let c = cr_big.read_chunk(&mut dl_big_br).await.unwrap().unwrap();
            vless_hdr.extend_from_slice(&c);
        }
        assert_eq!(&vless_hdr[..2], &[0x00, 0x00]);

        // Send seq=1 carrying 140 KiB of coalesced 1000-byte UDP datagrams (> MAX_UDP_ACC_BYTES = 128 KiB)
        let mut big_udp_body = Vec::with_capacity(140 * 1002);
        for _ in 0..140 {
            big_udp_body.extend_from_slice(&1000u16.to_be_bytes());
            big_udp_body.extend_from_slice(&[0x5Au8; 1000]);
        }
        assert!(big_udp_body.len() > MAX_UDP_ACC_BYTES);
        let mut p_big = TcpStream::connect(srv_addr).await.unwrap();
        p_big
            .write_all(
                format!(
                    "POST /xhttp/udpbig/1 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                    big_udp_body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        p_big.write_all(&big_udp_body).await.unwrap();
        let mut p_big_r = String::new();
        BufReader::new(p_big).read_line(&mut p_big_r).await.unwrap();
        assert!(p_big_r.contains("200 OK"), "got: {p_big_r}");

        // Receive at least one echoed 1000-byte datagram proving relay did NOT abort on >128 KiB POST!
        let mut got_udp = Vec::new();
        while got_udp.len() < 1002 {
            let c = timeout(Duration::from_secs(2), cr_big.read_chunk(&mut dl_big_br))
                .await
                .expect("140 KiB coalesced UDP POST must not abort session")
                .unwrap()
                .unwrap();
            got_udp.extend_from_slice(&c);
        }
        assert_eq!(u16::from_be_bytes([got_udp[0], got_udp[1]]), 1000);
        drop(dl_big_br);

        // 6. R3-5 regression: dial_tcp_targets fails over from dead target #0 to live echo target #1.
        let echo_addr = spawn_echo_server().await;
        let dead_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_lis.local_addr().unwrap();
        drop(dead_lis); // closed port -> instant ECONNREFUSED
        let targets = vec![TargetAddr::Ip(dead_addr), TargetAddr::Ip(echo_addr)];
        let failover_stream = dial_tcp_targets(
            &LoopbackOutbound,
            &targets,
            TokioInstant::now() + Duration::from_secs(5),
            &shutdown,
        )
        .await;
        assert!(
            failover_stream.is_some(),
            "dial_tcp_targets must fail over to second validated target"
        );

        // 7. R4-H2 regression: verify global `total_buffered_bytes` stays balanced (0) after session cleanup,
        // and concurrent reservation overshoot is blocked by `reserved_bytes` + `MAX_TOTAL_SESSION_BUFFER_BYTES`.
        {
            let table_arc = Mutex::new(SessionTable::default());
            {
                let mut t = table_arc.lock().unwrap();
                let g1 = t.alloc_gen();
                let mut s = PacketUpSession::new(g1, true);
                s.authenticated = true;
                s.buffered_bytes = 200 * 1024;
                s.reserved_bytes = 250 * 1024;
                t.total_buffered_bytes = 450 * 1024;
                t.sessions.insert("s1".to_string(), s);
            }
            let r1 = BufferReservation {
                table: &table_arc,
                session_target: Some(("s1".to_string(), 1)),
                seq: 1,
                bytes: 250 * 1024,
            };
            // Closing session while r1 is in-flight subtracts only buffered_bytes (200 KiB), leaving r1 (250 KiB)
            {
                let mut t = table_arc.lock().unwrap();
                t.remove_if_gen("s1", 1);
                assert_eq!(t.total_buffered_bytes, 250 * 1024);
            }
            // Dropping r1 restores total_buffered_bytes to exact 0 (zero drift)
            drop(r1);
            assert_eq!(table_arc.lock().unwrap().total_buffered_bytes, 0);
        }

        // 8. R4-L1 regression: continuous uplink UDP frames keep relay_stream_one_udp alive past udp_idle_timeout.
        {
            let sink_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sink_addr = sink_sock.local_addr().unwrap();
            let pkt = LoopbackUdp(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let (mut c_end, c_srv) = tokio::io::duplex(4096);
            let (c_rd, mut c_wr) = tokio::io::split(c_srv);
            let lease_u = guard
                .acquire(
                    &u1.hyphenated().to_string(),
                    "198.51.100.9",
                    ConnKind::Direct,
                )
                .unwrap();
            let stop_u = CancellationToken::new();
            let stop_u_for_sender = stop_u.clone();
            let sender = tokio::spawn(async move {
                // Send 4 uplink frames spaced 35ms apart (> 80ms udp_idle_timeout total = 140ms)
                for _ in 0..4 {
                    let mut chunk_payload = Vec::new();
                    chunk_payload.extend_from_slice(&4u16.to_be_bytes());
                    chunk_payload.extend_from_slice(b"ping");
                    let wire = format!("{:x}\r\n", chunk_payload.len());
                    if c_end.write_all(wire.as_bytes()).await.is_err()
                        || c_end.write_all(&chunk_payload).await.is_err()
                        || c_end.write_all(b"\r\n").await.is_err()
                    {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }
                let alive_after_140ms = !stop_u_for_sender.is_cancelled();
                let _ = c_end.write_all(b"0\r\n\r\n").await;
                stop_u_for_sender.cancel();
                alive_after_140ms
            });

            let body_reader_u = HttpBodyReader::new(true, None, true);
            let _ = relay_stream_one_udp(
                BufReader::new(c_rd),
                &mut c_wr,
                body_reader_u,
                &pkt,
                &TargetAddr::Ip(sink_addr),
                Vec::new(),
                &lease_u,
                stop_u,
                Duration::from_millis(80),
                Duration::from_millis(40),
            )
            .await;
            let alive = sender.await.unwrap();
            assert!(
                alive,
                "active uplink-only UDP traffic must refresh bidirectional idle timeout"
            );
            drop(lease_u);
        }

        // 9. R5-1 & R5-2 regression:
        //    (a) 64 out-of-order chunks filling `MAX_PENDING_SEQS` must NOT deadlock `seq == next_seq`!
        //    (b) Concurrent small `Transfer-Encoding: chunked` POSTs must NOT false-503 due to eager reservation!
        {
            let echo_v4 = match echo_addr.ip() {
                IpAddr::V4(v4) => v4,
                _ => unreachable!(),
            };
            let mut dl_ooo = TcpStream::connect(srv_addr).await.unwrap();
            dl_ooo
                .write_all(b"GET /xhttp/oootest HTTP/1.1\r\nHost: srv\r\n\r\n")
                .await
                .unwrap();
            let mut dl_ooo_br = BufReader::new(dl_ooo);
            let mut ooo_st = String::new();
            dl_ooo_br.read_line(&mut ooo_st).await.unwrap();
            assert!(ooo_st.contains("200 OK"));
            loop {
                let mut h = String::new();
                dl_ooo_br.read_line(&mut h).await.unwrap();
                if h.trim().is_empty() {
                    break;
                }
            }

            // Concurrent chunked pre-auth POST /0 and POST /1 (both small; must NOT false-503!)
            let init_tcp = encode_vless_tcp_req(u1, echo_v4, echo_addr.port(), b"A");
            let mut p0_c = TcpStream::connect(srv_addr).await.unwrap();
            let mut p1_c = TcpStream::connect(srv_addr).await.unwrap();
            p0_c.write_all(
                b"POST /xhttp/oootest/0 HTTP/1.1\r\nHost: srv\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
            p1_c.write_all(
                b"POST /xhttp/oootest/1 HTTP/1.1\r\nHost: srv\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
            // Send bodies after both heads entered pre_check concurrently
            p1_c.write_all(b"1\r\nB\r\n0\r\n\r\n").await.unwrap();
            let p0_wire = format!("{:x}\r\n", init_tcp.len());
            p0_c.write_all(p0_wire.as_bytes()).await.unwrap();
            p0_c.write_all(&init_tcp).await.unwrap();
            p0_c.write_all(b"\r\n0\r\n\r\n").await.unwrap();

            let mut r0 = String::new();
            let mut r1 = String::new();
            BufReader::new(p0_c).read_line(&mut r0).await.unwrap();
            BufReader::new(p1_c).read_line(&mut r1).await.unwrap();
            assert!(r0.contains("200 OK"), "chunked seq=0 got: {r0}");
            assert!(
                r1.contains("200 OK"),
                "concurrent chunked seq=1 must not false-503, got: {r1}"
            );

            let mut cr_ooo = HttpBodyReader::new(true, None, true);
            let mut got = Vec::new();
            while got.len() < 4 {
                let c = cr_ooo.read_chunk(&mut dl_ooo_br).await.unwrap().unwrap();
                got.extend_from_slice(&c);
            }
            assert_eq!(&got[..4], b"\x00\x00AB");

            // Now next_seq == 2. Fill all 64 out-of-order pending slots (seq 3..=66).
            for seq in 3..=(2 + MAX_PENDING_SEQS as u64) {
                let mut p = TcpStream::connect(srv_addr).await.unwrap();
                let req = format!(
                    "POST /xhttp/oootest/{seq} HTTP/1.1\r\nHost: srv\r\nContent-Length: 1\r\n\r\nx"
                );
                p.write_all(req.as_bytes()).await.unwrap();
                let mut rp = String::new();
                BufReader::new(p).read_line(&mut rp).await.unwrap();
                assert!(rp.contains("200 OK"), "seq={seq} got: {rp}");
            }
            // 65th out-of-order chunk (seq 67) must be rejected with 503
            let mut p_extra = TcpStream::connect(srv_addr).await.unwrap();
            p_extra
                .write_all(
                    format!(
                        "POST /xhttp/oootest/{} HTTP/1.1\r\nHost: srv\r\nContent-Length: 1\r\n\r\nx",
                        3 + MAX_PENDING_SEQS as u64
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut r_extra = String::new();
            BufReader::new(p_extra)
                .read_line(&mut r_extra)
                .await
                .unwrap();
            assert!(
                r_extra.contains("503"),
                "65th OOO must be 503, got: {r_extra}"
            );

            // Delayed in-order seq == 2 (`next_seq`) MUST succeed (200 OK) and drain all 65 chunks!
            let mut p_missing = TcpStream::connect(srv_addr).await.unwrap();
            p_missing
                .write_all(
                    b"POST /xhttp/oootest/2 HTTP/1.1\r\nHost: srv\r\nContent-Length: 1\r\n\r\n!",
                )
                .await
                .unwrap();
            let mut r_missing = String::new();
            BufReader::new(p_missing)
                .read_line(&mut r_missing)
                .await
                .unwrap();
            assert!(
                r_missing.contains("200 OK"),
                "delayed in-order next_seq must never deadlock with 503, got: {r_missing}"
            );

            let mut drained = Vec::new();
            while drained.len() < 1 + MAX_PENDING_SEQS {
                let c = timeout(Duration::from_secs(2), cr_ooo.read_chunk(&mut dl_ooo_br))
                    .await
                    .expect("all 65 chunks must drain after missing next_seq arrives")
                    .unwrap()
                    .unwrap();
                drained.extend_from_slice(&c);
            }
            assert_eq!(drained[0], b'!');
            assert_eq!(drained.len(), 1 + MAX_PENDING_SEQS);
            drop(dl_ooo_br);
        }

        // 10. R7-1 & R7-2 regression:
        //    (a) Exact max-size (256 KiB) OOO POST on an empty authenticated session succeeds (200 OK),
        //        and a subsequent max-size (256 KiB) in-order seq==next_seq POST also succeeds and drains both.
        //    (b) Filling global OOO cap (`MAX_TOTAL_OOO_BUFFER_BYTES`) rejects further OOO POSTs (both
        //        Content-Length pre-check and chunked `try_grow`) with 503 while in-order `seq == next_seq`
        //        and new-session `seq == 0` uploads still succeed without deadlocking.
        {
            let echo_v4 = match echo_addr.ip() {
                IpAddr::V4(v4) => v4,
                _ => unreachable!(),
            };
            let mut dl_r7 = TcpStream::connect(srv_addr).await.unwrap();
            dl_r7
                .write_all(b"GET /xhttp/r7cap HTTP/1.1\r\nHost: srv\r\n\r\n")
                .await
                .unwrap();
            let mut dl_r7_br = BufReader::new(dl_r7);
            let mut r7_st = String::new();
            dl_r7_br.read_line(&mut r7_st).await.unwrap();
            assert!(r7_st.contains("200 OK"));
            loop {
                let mut h = String::new();
                dl_r7_br.read_line(&mut h).await.unwrap();
                if h.trim().is_empty() {
                    break;
                }
            }

            let init_r7 = encode_vless_tcp_req(u1, echo_v4, echo_addr.port(), b"I");
            let mut p0_r7 = TcpStream::connect(srv_addr).await.unwrap();
            p0_r7
                .write_all(
                    format!(
                        "POST /xhttp/r7cap/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                        init_r7.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            p0_r7.write_all(&init_r7).await.unwrap();
            let mut r0_r7 = String::new();
            BufReader::new(p0_r7).read_line(&mut r0_r7).await.unwrap();
            assert!(r0_r7.contains("200 OK"), "r7 seq=0 got: {r0_r7}");

            let mut cr_r7 = HttpBodyReader::new(true, None, true);
            let mut got_r7 = Vec::new();
            while got_r7.len() < 3 {
                let c = cr_r7.read_chunk(&mut dl_r7_br).await.unwrap().unwrap();
                got_r7.extend_from_slice(&c);
            }
            assert_eq!(&got_r7[..3], b"\x00\x00I");

            // (a) R7-2: Full 256 KiB OOO POST (seq=2 while next_seq==1) must succeed on empty session.
            let full_ooo = vec![b'B'; MAX_PACKET_UP_BODY_BYTES];
            let mut p2_full = TcpStream::connect(srv_addr).await.unwrap();
            p2_full
                .write_all(
                    format!(
                        "POST /xhttp/r7cap/2 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                        full_ooo.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            p2_full.write_all(&full_ooo).await.unwrap();
            let mut r2_full = String::new();
            BufReader::new(p2_full)
                .read_line(&mut r2_full)
                .await
                .unwrap();
            assert!(
                r2_full.contains("200 OK"),
                "full 256 KiB OOO POST must fit in ooo_byte_cap, got: {r2_full}"
            );

            // Followed by full 256 KiB in-order POST (seq=1 == next_seq) -> must fit and drain both!
            let full_in_order = vec![b'A'; MAX_PACKET_UP_BODY_BYTES];
            let mut p1_full = TcpStream::connect(srv_addr).await.unwrap();
            p1_full
                .write_all(
                    format!(
                        "POST /xhttp/r7cap/1 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                        full_in_order.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            p1_full.write_all(&full_in_order).await.unwrap();
            let mut r1_full = String::new();
            BufReader::new(p1_full)
                .read_line(&mut r1_full)
                .await
                .unwrap();
            assert!(
                r1_full.contains("200 OK"),
                "full 256 KiB in-order POST must fit alongside full OOO POST, got: {r1_full}"
            );

            let want_total = 2 * MAX_PACKET_UP_BODY_BYTES;
            let mut echoed = 0usize;
            while echoed < want_total {
                let c = timeout(Duration::from_secs(3), cr_r7.read_chunk(&mut dl_r7_br))
                    .await
                    .expect("both 256 KiB chunks must drain through echo")
                    .unwrap()
                    .unwrap();
                echoed += c.len();
            }
            assert_eq!(echoed, want_total);

            // (b) R7-1: Saturate global OOO cap (`MAX_TOTAL_OOO_BUFFER_BYTES - CHUNK_MEM_OVERHEAD`)
            // so chunked OOO POST enters `PreCheck` and is rejected in `BufferReservation::try_grow`,
            // Content-Length OOO POST is rejected in `PreCheck`, while in-order `seq=3` & new `seq=0` succeed!
            {
                let mut t = server.sessions.lock().unwrap();
                let g = t.alloc_gen();
                let mut parked = PacketUpSession::new(g, true);
                parked.authenticated = true;
                let fill = (MAX_TOTAL_OOO_BUFFER_BYTES - CHUNK_MEM_OVERHEAD)
                    .saturating_sub(t.total_buffered_bytes);
                parked.buffered_bytes = fill;
                t.total_buffered_bytes += fill;
                t.sessions.insert("parked_ooo".to_string(), parked);
            }

            // Content-Length OOO POST (seq=4 > next_seq=3) -> 503 in PreCheck
            let mut ooo_cl = TcpStream::connect(srv_addr).await.unwrap();
            ooo_cl
                .write_all(
                    b"POST /xhttp/r7cap/4 HTTP/1.1\r\nHost: srv\r\nContent-Length: 10\r\n\r\n0123456789",
                )
                .await
                .unwrap();
            let mut r_ooo_cl = String::new();
            BufReader::new(ooo_cl)
                .read_line(&mut r_ooo_cl)
                .await
                .unwrap();
            assert!(
                r_ooo_cl.contains("503"),
                "Content-Length OOO POST must 503 at global OOO cap, got: {r_ooo_cl}"
            );

            // Chunked OOO POST (seq=4 > next_seq=3) -> passes PreCheck (64 B) then 503 in try_grow
            let mut ooo_ch = TcpStream::connect(srv_addr).await.unwrap();
            ooo_ch
                .write_all(
                    b"POST /xhttp/r7cap/4 HTTP/1.1\r\nHost: srv\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
            let mut r_ooo_ch = String::new();
            BufReader::new(ooo_ch)
                .read_line(&mut r_ooo_ch)
                .await
                .unwrap();
            assert!(
                r_ooo_ch.contains("503"),
                "chunked OOO POST must 503 in try_grow at global OOO cap, got: {r_ooo_ch}"
            );

            // In-order POST (seq=3 == next_seq) MUST succeed (200 OK) using reserved global headroom!
            let mut in_ord = TcpStream::connect(srv_addr).await.unwrap();
            in_ord
                .write_all(
                    b"POST /xhttp/r7cap/3 HTTP/1.1\r\nHost: srv\r\nContent-Length: 4\r\n\r\nOKAY",
                )
                .await
                .unwrap();
            let mut r_in_ord = String::new();
            BufReader::new(in_ord)
                .read_line(&mut r_in_ord)
                .await
                .unwrap();
            assert!(
                r_in_ord.contains("200 OK"),
                "in-order next_seq POST must succeed even when global OOO cap is full, got: {r_in_ord}"
            );
            let mut tail_echo = Vec::new();
            while tail_echo.len() < 4 {
                let c = timeout(Duration::from_secs(2), cr_r7.read_chunk(&mut dl_r7_br))
                    .await
                    .expect("in-order payload must echo while global OOO cap is saturated")
                    .unwrap()
                    .unwrap();
                tail_echo.extend_from_slice(&c);
            }
            assert_eq!(&tail_echo[..4], b"OKAY");

            // New session POST-before-GET seq=0 MUST also succeed using global in-order headroom!
            let new_init = encode_vless_tcp_req(u1, echo_v4, echo_addr.port(), b"Z");
            let mut p_new0 = TcpStream::connect(srv_addr).await.unwrap();
            p_new0
                .write_all(
                    format!(
                        "POST /xhttp/r7new0/0 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                        new_init.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            p_new0.write_all(&new_init).await.unwrap();
            let mut r_new0 = String::new();
            BufReader::new(p_new0).read_line(&mut r_new0).await.unwrap();
            assert!(
                r_new0.contains("200 OK"),
                "new session seq=0 must succeed even when global OOO cap is full, got: {r_new0}"
            );

            {
                let mut t = server.sessions.lock().unwrap();
                t.remove_session_entry("parked_ooo");
                t.remove_session_entry("r7new0");
            }

            // R8-L1 regression: a 128 KiB + 1 OOO upload must shrink geometric Vec slack before queueing.
            let slack_len = 128 * 1024 + 1;
            let slack_body = vec![b'S'; slack_len];
            let mut p_slack = TcpStream::connect(srv_addr).await.unwrap();
            p_slack
                .write_all(
                    format!(
                        "POST /xhttp/r7cap/5 HTTP/1.1\r\nHost: srv\r\nContent-Length: {}\r\n\r\n",
                        slack_body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            p_slack.write_all(&slack_body).await.unwrap();
            let mut r_slack = String::new();
            BufReader::new(p_slack)
                .read_line(&mut r_slack)
                .await
                .unwrap();
            assert!(
                r_slack.contains("200 OK"),
                "128 KiB + 1 OOO POST got: {r_slack}"
            );
            {
                let t = server.sessions.lock().unwrap();
                let stored = t
                    .sessions
                    .get("r7cap")
                    .and_then(|s| s.pending.get(&5))
                    .expect("seq=5 must be queued in pending");
                assert_eq!(stored.len(), slack_len);
                assert_eq!(
                    stored.capacity(),
                    slack_len,
                    "queued packet-up Vec must not retain ~2x geometric slack"
                );
            }
            drop(dl_r7_br);
        }

        shutdown.cancel();
    }
}
