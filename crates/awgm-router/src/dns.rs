use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use lru::LruCache;
use regex_lite::{Regex, RegexBuilder};
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket, lookup_host};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use awgm_crypto::random_bytes;
use awgm_crypto::tls::{build_quic_client_config_with_ca, build_tls_client_config};
use awgm_proto::config::{DnsConfig, DnsRuleConfig, DnsServerConfig, parse_ip_or_cidr};
use awgm_proto::{BoxFuture, DomainResolver, OutboundLookup, ProxyStream, TargetAddr};

use crate::autolist::unwrap_v4_mapped;
use crate::fakeip::FakeIpPool;
use crate::ruleset::{
    RuleSetData, RuleSetMap, matches_strict_subdomain_set, matches_suffix_set, normalize_host,
    normalize_suffix, parse_ip_or_cidr as parse_cidr_net,
};

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;
const RCODE_NOERROR: u8 = 0;
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

const MAX_CONCURRENT_DNS_FORWARDS: usize = 128;
const DNS_CACHE_CAPACITY: usize = 2048;
/// Skip caching oversized EDNS0/DNSSEC replies so 2048 entries stay bounded to ~3 MiB on MIPS32.
const DNS_CACHE_MAX_REPLY_BYTES: usize = 1536;
const DNS_MIN_TTL_SECS: u32 = 5;
const DNS_MAX_TTL_SECS: u32 = 3600;
const DNS_NXDOMAIN_MAX_TTL_SECS: u32 = 60;
const DNS_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_DUAL_STACK_GRACE: Duration = Duration::from_millis(150);
const MAX_DNS_RESOLVE_DEPTH: usize = 4;
const MAX_DOH_HEADER_BYTES: usize = 16_384;
const MAX_DOH_BODY_BYTES: usize = 65_535;

tokio::task_local! {
    static DNS_RESOLVE_STACK: Arc<Vec<String>>;
}

static FALLBACK_TXID: AtomicU16 = AtomicU16::new(0x1337);

fn next_dns_txid() -> u16 {
    let mut b = [0u8; 2];
    if random_bytes(&mut b).is_ok() {
        u16::from_be_bytes(b)
    } else {
        FALLBACK_TXID.fetch_add(1, AtomicOrdering::Relaxed)
    }
}

/// RFC 7871 EDNS0 Client Subnet (`client_subnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EdnsClientSubnet {
    pub(crate) family: u16, // 1 = IPv4, 2 = IPv6
    pub(crate) source_prefix: u8,
    pub(crate) addr: Vec<u8>,
}

pub(crate) fn parse_edns_client_subnet(raw: &str) -> Result<EdnsClientSubnet> {
    let (ip, prefix) = parse_ip_or_cidr(raw)?;
    let (family, full_bytes): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let byte_len = usize::from(prefix).div_ceil(8);
    let mut addr = full_bytes[..byte_len].to_vec();
    let rem_bits = prefix % 8;
    if rem_bits != 0
        && let Some(last) = addr.last_mut()
    {
        *last &= !((1u8 << (8 - rem_bits)) - 1);
    }
    Ok(EdnsClientSubnet {
        family,
        source_prefix: prefix,
        addr,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientQueryEcs {
    None,
    Present(EdnsClientSubnet),
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueryEdnsInfo {
    rd: bool,
    cd: bool,
    has_edns0: bool,
    udp_payload_size: u16,
    do_bit: bool,
    ecs: ClientQueryEcs,
}

/// Inspects a DNS query header and EDNS0 OPT record (TYPE 41) for RD/CD/DO flags, client UDP
/// payload size, and RFC 7871 ECS (Option Code 8) so cache keys and UDP truncation stay compliant.
fn inspect_query_edns0(query: &[u8]) -> QueryEdnsInfo {
    let malformed = |rd: bool, cd: bool| QueryEdnsInfo {
        rd,
        cd,
        has_edns0: false,
        udp_payload_size: 512,
        do_bit: false,
        ecs: ClientQueryEcs::Malformed,
    };
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return malformed(false, false);
    }
    let rd = (query[2] & 0x01) != 0;
    let cd = (query[3] & 0x10) != 0;
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(query, pos) else {
            return malformed(rd, cd);
        };
        if next + 4 > query.len() {
            return malformed(rd, cd);
        }
        pos = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_dns_name(query, pos) else {
            return malformed(rd, cd);
        };
        if next + 10 > query.len() {
            return malformed(rd, cd);
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > query.len() {
            return malformed(rd, cd);
        }
        pos += rdlen;
    }

    let mut has_edns0 = false;
    let mut udp_payload_size = 512u16;
    let mut do_bit = false;
    let mut ecs = ClientQueryEcs::None;
    let mut opt_count = 0usize;

    for _ in 0..arcount {
        let Some(next) = skip_dns_name(query, pos) else {
            return malformed(rd, cd);
        };
        if next + 10 > query.len() {
            return malformed(rd, cd);
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > query.len() {
            return malformed(rd, cd);
        }
        if rtype == 41 {
            opt_count += 1;
            // RFC 6891 §6.1.1 / §6.1.3: at most one OPT RR, owner must be root (0x00), EDNS version == 0.
            if opt_count > 1 || query[pos] != 0x00 || query[next + 5] != 0 {
                return malformed(rd, cd);
            }
            has_edns0 = true;
            udp_payload_size = u16::from_be_bytes([query[next + 2], query[next + 3]]).max(512);
            do_bit = (query[next + 6] & 0x80) != 0;
            let mut op = rdata_start;
            while op + 4 <= rdata_end {
                let code = u16::from_be_bytes([query[op], query[op + 1]]);
                let olen = u16::from_be_bytes([query[op + 2], query[op + 3]]) as usize;
                op += 4;
                if op + olen > rdata_end {
                    return malformed(rd, cd);
                }
                if code == 8 {
                    if olen < 4 || matches!(ecs, ClientQueryEcs::Present(_)) {
                        return malformed(rd, cd);
                    }
                    let family = u16::from_be_bytes([query[op], query[op + 1]]);
                    let source_prefix = query[op + 2];
                    let addr = query[op + 4..op + olen].to_vec();
                    let max_prefix = match family {
                        1 => 32,
                        2 => 128,
                        _ => return malformed(rd, cd),
                    };
                    if source_prefix > max_prefix
                        || addr.len() != usize::from(source_prefix).div_ceil(8)
                    {
                        return malformed(rd, cd);
                    }
                    ecs = ClientQueryEcs::Present(EdnsClientSubnet {
                        family,
                        source_prefix,
                        addr,
                    });
                }
                op += olen;
            }
            if op != rdata_end {
                return malformed(rd, cd);
            }
        }
        pos = rdata_end;
    }
    if pos != query.len() {
        return QueryEdnsInfo {
            rd,
            cd,
            has_edns0,
            udp_payload_size,
            do_bit,
            ecs: ClientQueryEcs::Malformed,
        };
    }
    QueryEdnsInfo {
        rd,
        cd,
        has_edns0,
        udp_payload_size,
        do_bit,
        ecs,
    }
}

/// Inspects a DNS reply's EDNS0 OPT RR (if present) and returns its 8-bit extended RCODE
/// (`TTL[0]`, upper bits of the RFC 6891 12-bit RCODE). Returns `Some(0)` when no OPT RR
/// is present, or `None` when the wire sections are malformed or contain duplicate OPT RRs.
fn extract_reply_edns_ext_rcode(reply: &[u8]) -> Option<u8> {
    if reply.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let ancount = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let nscount = u16::from_be_bytes([reply[8], reply[9]]) as usize;
    let arcount = u16::from_be_bytes([reply[10], reply[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(reply, pos)?;
        if next + 4 > reply.len() {
            return None;
        }
        pos = next + 4;
    }
    for _ in 0..ancount.saturating_add(nscount) {
        let next = skip_dns_name(reply, pos)?;
        if next + 10 > reply.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([reply[next + 8], reply[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > reply.len() {
            return None;
        }
        pos += rdlen;
    }

    let mut ext_rcode = 0u8;
    let mut opt_count = 0usize;
    for _ in 0..arcount {
        let next = skip_dns_name(reply, pos)?;
        if next + 10 > reply.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([reply[next], reply[next + 1]]);
        let rdlen = u16::from_be_bytes([reply[next + 8], reply[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > reply.len() {
            return None;
        }
        if rtype == 41 {
            opt_count += 1;
            if opt_count > 1 {
                return None;
            }
            ext_rcode = reply[next + 4];
        }
        pos = rdata_end;
    }
    Some(ext_rcode)
}

/// Strips a trailing EDNS0 OPT RR (`TYPE=41`) from `reply` when we synthesized EDNS0 solely
/// for `client_subnet` on behalf of a non-EDNS0 client (RFC 6891 §6.1.1).
/// Returns `true` if `reply` now contains no OPT RR; returns `false` if a non-trailing OPT RR
/// or malformed section prevented safe removal (callers must skip caching under `has_edns0 = false`).
fn strip_trailing_edns0_opt(reply: &mut Vec<u8>) -> bool {
    if reply.len() < 12 {
        return false;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let ancount = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let nscount = u16::from_be_bytes([reply[8], reply[9]]) as usize;
    let arcount = u16::from_be_bytes([reply[10], reply[11]]) as usize;
    if arcount == 0 {
        return true;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(reply, pos) else {
            return false;
        };
        if next + 4 > reply.len() {
            return false;
        }
        pos = next + 4;
    }
    for _ in 0..ancount.saturating_add(nscount) {
        let Some(next) = skip_dns_name(reply, pos) else {
            return false;
        };
        if next + 10 > reply.len() {
            return false;
        }
        let rdlen = u16::from_be_bytes([reply[next + 8], reply[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > reply.len() {
            return false;
        }
        pos += rdlen;
    }

    let mut trailing_opt_start: Option<usize> = None;
    for ar_idx in 0..arcount {
        let rr_start = pos;
        let Some(next) = skip_dns_name(reply, pos) else {
            return false;
        };
        if next + 10 > reply.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([reply[next], reply[next + 1]]);
        let rdlen = u16::from_be_bytes([reply[next + 8], reply[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > reply.len() {
            return false;
        }
        if rtype == 41 {
            if ar_idx + 1 != arcount {
                // Non-trailing OPT RR cannot be spliced out without shifting compression pointers.
                return false;
            }
            trailing_opt_start = Some(rr_start);
        }
        pos = rdata_end;
    }
    if pos != reply.len() {
        return false;
    }
    if let Some(opt_start) = trailing_opt_start {
        reply.truncate(opt_start);
        let new_ar = (arcount as u16).saturating_sub(1);
        reply[10..12].copy_from_slice(&new_ar.to_be_bytes());
    }
    true
}

/// Attempts to inject RFC 7871 EDNS0 Client Subnet (Option Code 8) into a DNS query wire packet.
/// Returns `Some(pkt)` when ECS is present (either already supplied or injected), or `None` when
/// the packet is malformed, carries trailing bytes / RRs after OPT, or would overflow `u16::MAX`
/// (callers must bypass ECS cache).
fn try_inject_edns0_client_subnet(query: &[u8], ecs: &EdnsClientSubnet) -> Option<Vec<u8>> {
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let next = skip_dns_name(query, pos)?;
        if next + 4 > query.len() {
            return None;
        }
        pos = next + 4;
    }
    for _ in 0..(ancount + nscount) {
        let next = skip_dns_name(query, pos)?;
        if next + 10 > query.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > query.len() {
            return None;
        }
        pos += rdlen;
    }

    // Build RFC 7871 ECS option TLV: code=8 (2B) || len (2B) || family (2B) || src_prefix (1B) || scope=0 (1B) || addr
    let opt_data_len = 4 + ecs.addr.len();
    let mut ecs_tlv = Vec::with_capacity(4 + opt_data_len);
    ecs_tlv.extend_from_slice(&8u16.to_be_bytes());
    ecs_tlv.extend_from_slice(&(opt_data_len as u16).to_be_bytes());
    ecs_tlv.extend_from_slice(&ecs.family.to_be_bytes());
    ecs_tlv.push(ecs.source_prefix);
    ecs_tlv.push(0); // scope prefix-length = 0 in queries
    ecs_tlv.extend_from_slice(&ecs.addr);

    // Inspect all Additional RRs for an existing EDNS0 OPT pseudo-RR (TYPE 41) and ensure no
    // trailing garbage bytes follow the final RR.
    let mut opt_rr: Option<(usize, usize, usize, usize, bool)> = None;
    for ar_idx in 0..arcount {
        let next = skip_dns_name(query, pos)?;
        if next + 10 > query.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rdlen_off = next + 8;
        let rdlen = u16::from_be_bytes([query[rdlen_off], query[rdlen_off + 1]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > query.len() {
            return None;
        }
        if rtype == 41 {
            if opt_rr.is_some() {
                return None;
            }
            let mut has_ecs = false;
            let mut op = rdata_start;
            while op + 4 <= rdata_end {
                let code = u16::from_be_bytes([query[op], query[op + 1]]);
                let olen = u16::from_be_bytes([query[op + 2], query[op + 3]]) as usize;
                op += 4;
                if op + olen > rdata_end {
                    return None;
                }
                if code == 8 {
                    has_ecs = true;
                }
                op += olen;
            }
            if op != rdata_end {
                return None;
            }
            opt_rr = Some((ar_idx, rdlen_off, rdlen, rdata_end, has_ecs));
        }
        pos = rdata_end;
    }
    if pos != query.len() {
        return None;
    }

    if let Some((ar_idx, rdlen_off, rdlen, rdata_end, has_ecs)) = opt_rr {
        if has_ecs {
            return Some(query.to_vec());
        }
        // Do not splice bytes ahead of subsequent Additional RRs (could invalidate compression pointers).
        if ar_idx + 1 < arcount {
            return None;
        }
        let new_rdlen = rdlen.checked_add(ecs_tlv.len())?;
        if new_rdlen > usize::from(u16::MAX)
            || query.len().checked_add(ecs_tlv.len())? > usize::from(u16::MAX)
        {
            return None;
        }
        let mut out = Vec::with_capacity(query.len() + ecs_tlv.len());
        out.extend_from_slice(&query[..rdata_end]);
        out.extend_from_slice(&ecs_tlv);
        out.extend_from_slice(&query[rdata_end..]);
        out[rdlen_off..rdlen_off + 2].copy_from_slice(&(new_rdlen as u16).to_be_bytes());
        return Some(out);
    }

    let new_ar = (arcount as u16).checked_add(1)?;
    if query.len().checked_add(11)?.checked_add(ecs_tlv.len())? > usize::from(u16::MAX) {
        return None;
    }
    // No OPT RR present -> append a new EDNS0 OPT RR (UDP payload 1232) carrying ECS
    let mut out = Vec::with_capacity(query.len() + 11 + ecs_tlv.len());
    out.extend_from_slice(query);
    out[10..12].copy_from_slice(&new_ar.to_be_bytes());
    out.push(0x00); // root name
    out.extend_from_slice(&41u16.to_be_bytes()); // TYPE=OPT
    out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
    out.extend_from_slice(&[0u8; 4]); // ext RCODE / version / flags
    out.extend_from_slice(&(ecs_tlv.len() as u16).to_be_bytes());
    out.extend_from_slice(&ecs_tlv);
    Some(out)
}

#[cfg(test)]
pub(crate) fn inject_edns0_client_subnet(query: &[u8], ecs: &EdnsClientSubnet) -> Vec<u8> {
    try_inject_edns0_client_subnet(query, ecs).unwrap_or_else(|| query.to_vec())
}

struct QuicDnsConn {
    epoch: u32,
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _h3_ctrl: Option<quinn::SendStream>,
}

impl Drop for QuicDnsConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"closed");
    }
}

#[derive(Default)]
struct QuicDnsPoolInner {
    conn: Mutex<Option<Arc<QuicDnsConn>>>,
    dial_mu: tokio::sync::Mutex<()>,
}

type QuicDnsPool = Arc<QuicDnsPoolInner>;

fn new_quic_dns_pool() -> QuicDnsPool {
    Arc::new(QuicDnsPoolInner::default())
}

impl DnsUpstream {
    fn has_detour(&self) -> bool {
        match self {
            Self::Udp { detour, .. }
            | Self::Tcp { detour, .. }
            | Self::Dot { detour, .. }
            | Self::Doh { detour, .. } => detour.is_some(),
            Self::Doq { .. } | Self::Doh3 { .. } | Self::Local | Self::FakeIp | Self::Rcode(_) => {
                false
            }
        }
    }

    fn is_forwarding(&self) -> bool {
        !matches!(self, Self::FakeIp | Self::Rcode(_))
    }
}

#[derive(Clone)]
enum DnsUpstream {
    Udp {
        target: TargetAddr,
        detour: Option<String>,
    },
    Tcp {
        target: TargetAddr,
        detour: Option<String>,
    },
    Dot {
        target: TargetAddr,
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        detour: Option<String>,
    },
    Doh {
        target: TargetAddr,
        host_header: String,
        server_name: String,
        path: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        detour: Option<String>,
    },
    Doq {
        target: TargetAddr,
        server_name: String,
        quic_cfg: Arc<dyn quinn::crypto::ClientConfig>,
        pool: QuicDnsPool,
    },
    Doh3 {
        target: TargetAddr,
        host_header: String,
        server_name: String,
        path: String,
        quic_cfg: Arc<dyn quinn::crypto::ClientConfig>,
        pool: QuicDnsPool,
    },
    Local,
    FakeIp,
    Rcode(u8),
}

struct NamedDnsServer {
    tag: String,
    upstream: DnsUpstream,
    client_subnet: Option<EdnsClientSubnet>,
    domain_resolver: Option<String>,
    domain_strategy: Option<String>,
}

#[derive(Debug, Clone)]
struct PredefinedRr {
    qtype: u16,
    ttl: u32,
    rdata: Vec<u8>,
}

#[derive(Debug, Clone)]
enum DnsRuleAction {
    Server(String),
    Reject {
        rcode: u8,
        drop: bool,
    },
    Predefined {
        rcode: u8,
        answers: Vec<PredefinedRr>,
    },
    Return,
}

/// Non-matcher metadata/action keys that sing-box configs may attach to DNS rules
/// without narrowing which queries match.
const KNOWN_DNS_NON_MATCHER_KEYS: &[&str] = &[
    "tag",
    "disable_cache",
    "rewrite_ttl",
    "strategy",
    "mode",
    "ns",
    "extra",
    "server",
];

fn unsupported_dns_matcher_keys(extra: &HashMap<String, serde_json::Value>) -> Vec<&str> {
    let mut keys: Vec<&str> = extra
        .keys()
        .map(String::as_str)
        .filter(|k| !KNOWN_DNS_NON_MATCHER_KEYS.contains(k))
        .collect();
    keys.sort_unstable();
    keys
}

fn encode_dns_wire_name(name: &str) -> Result<Vec<u8>> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(vec![0]);
    }
    if trimmed.len() > 253 {
        bail!("DNS name '{name}' exceeds 253-byte limit");
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in '{name}'");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        bail!("DNS wire name '{name}' exceeds 255-byte RFC 1035 limit");
    }
    Ok(out)
}

fn parse_predefined_rr(raw: &str) -> Result<PredefinedRr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty predefined DNS answer RR");
    }
    let mut parts = trimmed.split_whitespace();
    let _owner = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing owner in predefined DNS RR '{raw}'"))?;
    let mut next = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("incomplete predefined DNS RR '{raw}'"))?;
    let mut ttl = 60u32;
    if let Ok(parsed_ttl) = next.parse::<u32>() {
        ttl = parsed_ttl;
        next = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing type in predefined DNS RR '{raw}'"))?;
    }
    if next.eq_ignore_ascii_case("IN") {
        next = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing type in predefined DNS RR '{raw}'"))?;
    }
    let rr_type = next.to_ascii_uppercase();
    let rdata_tokens: Vec<&str> = parts.collect();
    if rdata_tokens.is_empty() {
        bail!("missing rdata in predefined DNS RR '{raw}'");
    }
    let (qtype, rdata) = match rr_type.as_str() {
        "A" => {
            let ip: Ipv4Addr = rdata_tokens[0]
                .parse()
                .with_context(|| format!("invalid A record IP in '{raw}'"))?;
            (QTYPE_A, ip.octets().to_vec())
        }
        "AAAA" => {
            let ip: Ipv6Addr = rdata_tokens[0]
                .parse()
                .with_context(|| format!("invalid AAAA record IP in '{raw}'"))?;
            (QTYPE_AAAA, ip.octets().to_vec())
        }
        "CNAME" => (5u16, encode_dns_wire_name(rdata_tokens[0])?),
        "TXT" => {
            let joined = rdata_tokens.join(" ");
            let text = joined
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(&joined);
            let bytes = text.as_bytes();
            let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 255 + 1);
            if bytes.is_empty() {
                out.push(0);
            } else {
                for chunk in bytes.chunks(255) {
                    out.push(chunk.len() as u8);
                    out.extend_from_slice(chunk);
                }
            }
            if out.len() > usize::from(u16::MAX) {
                bail!("predefined TXT rdata exceeds 65535-byte DNS limit");
            }
            (16u16, out)
        }
        other => bail!("unsupported predefined DNS RR type '{other}' in '{raw}'"),
    };
    Ok(PredefinedRr { qtype, ttl, rdata })
}

fn normalize_dns_strategy(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => Ok(norm),
        other => bail!("unsupported DNS strategy '{other}'"),
    }
}

struct CompiledDnsRule {
    domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    /// Strict subdomain-only suffixes (leading `.example.com`), aligned with `router.rs` & `ruleset.rs`.
    domain_subdomains: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regexes: Vec<Regex>,
    source_ip_cidrs: Vec<IpNet>,
    rule_sets: Vec<String>,
    rule_set_ip_cidr_match_source: bool,
    query_types: HashSet<u16>,
    has_outbound_cond: bool,
    never_matches: bool,
    invert: bool,
    action: DnsRuleAction,
    client_subnet: Option<EdnsClientSubnet>,
    disable_cache: bool,
    rewrite_ttl: Option<u32>,
    strategy: Option<String>,
}

impl CompiledDnsRule {
    fn compile(r: &DnsRuleConfig) -> Result<Self> {
        let mut domains = HashSet::new();
        for d in &r.domain.0 {
            let norm = normalize_host(d);
            if norm.is_empty() {
                bail!("empty domain matcher '{d}' in DNS rule");
            }
            domains.insert(norm);
        }
        let mut domain_suffixes = HashSet::new();
        let mut domain_subdomains = HashSet::new();
        for s in &r.domain_suffix.0 {
            let trimmed = s.trim();
            if let Some(sub) = trimmed.strip_prefix('.') {
                let norm = normalize_suffix(sub);
                if norm.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in DNS rule");
                }
                domain_subdomains.insert(norm);
            } else {
                let norm = normalize_suffix(trimmed);
                if norm.is_empty() {
                    bail!("empty domain_suffix matcher '{s}' in DNS rule");
                }
                domain_suffixes.insert(norm);
            }
        }
        let mut domain_keywords = Vec::with_capacity(r.domain_keyword.0.len());
        for k in &r.domain_keyword.0 {
            let norm = k.trim().to_ascii_lowercase();
            if norm.is_empty() {
                bail!("empty domain_keyword matcher in DNS rule");
            }
            domain_keywords.push(norm);
        }
        const MAX_DNS_REGEX_SIZE: usize = 256 * 1024;
        let mut domain_regexes = Vec::with_capacity(r.domain_regex.0.len());
        for pat in &r.domain_regex.0 {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                bail!("empty domain_regex matcher in DNS rule");
            }
            let re = RegexBuilder::new(trimmed)
                .case_insensitive(true)
                .size_limit(MAX_DNS_REGEX_SIZE)
                .build()
                .with_context(|| format!("invalid DNS domain_regex '{pat}'"))?;
            domain_regexes.push(re);
        }
        let mut source_ip_cidrs = Vec::with_capacity(r.source_ip_cidr.0.len());
        for c in &r.source_ip_cidr.0 {
            source_ip_cidrs.push(parse_cidr_net(c)?);
        }
        let mut query_types = HashSet::new();
        for qt in &r.query_type.0 {
            let code = parse_qtype_name(qt)
                .ok_or_else(|| anyhow::anyhow!("unsupported DNS rule query_type '{qt}'"))?;
            query_types.insert(code);
        }
        let unknown_keys = unsupported_dns_matcher_keys(&r.extra);
        let never_matches = if !unknown_keys.is_empty() {
            log::warn!(
                "DNS rule contains unsupported matcher key(s) {:?}; disabling rule to prevent catch-all widening",
                unknown_keys
            );
            true
        } else {
            false
        };
        let action = match r
            .action
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("reject") => {
                let drop = !r.no_drop
                    && r.method
                        .as_deref()
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("drop"));
                let rcode = r
                    .rcode
                    .as_deref()
                    .map(parse_rcode_str)
                    .unwrap_or(RCODE_REFUSED);
                DnsRuleAction::Reject { rcode, drop }
            }
            Some("predefined") => {
                let rcode = r
                    .rcode
                    .as_deref()
                    .map(parse_rcode_str)
                    .unwrap_or(RCODE_NOERROR);
                let mut answers = Vec::with_capacity(r.answer.0.len());
                for line in &r.answer.0 {
                    match parse_predefined_rr(line) {
                        Ok(rr) => answers.push(rr),
                        Err(e) => {
                            log::warn!("skipping invalid predefined DNS answer '{line}': {e:#}");
                        }
                    }
                }
                DnsRuleAction::Predefined { rcode, answers }
            }
            Some("return") => DnsRuleAction::Return,
            _ => match r.server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(srv) => DnsRuleAction::Server(srv.to_string()),
                None => DnsRuleAction::Return,
            },
        };
        let client_subnet = r
            .client_subnet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_edns_client_subnet)
            .transpose()?;
        let disable_cache = match r.extra.get("disable_cache") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(other) => bail!("invalid DNS rule disable_cache value '{other}' (expected bool)"),
        };
        let rewrite_ttl = match r.extra.get("rewrite_ttl") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => {
                let raw_ttl = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid DNS rule rewrite_ttl value '{v}'"))?;
                Some(raw_ttl)
            }
        };
        let strategy = match r.extra.get("strategy") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(normalize_dns_strategy(t)?)
                }
            }
            Some(other) => bail!("invalid DNS rule strategy value '{other}' (expected string)"),
        };
        Ok(Self {
            domains,
            domain_suffixes,
            domain_subdomains,
            domain_keywords,
            domain_regexes,
            source_ip_cidrs,
            rule_sets: r.rule_set.0.clone(),
            rule_set_ip_cidr_match_source: r.rule_set_ip_cidr_match_source,
            query_types,
            has_outbound_cond: !r.outbound.0.is_empty(),
            never_matches,
            invert: r.invert,
            action,
            client_subnet,
            disable_cache,
            rewrite_ttl,
            strategy,
        })
    }

    fn matches(
        &self,
        qname: &str,
        qtype: u16,
        client_ip: Option<IpAddr>,
        rule_sets: &HashMap<String, RuleSetData>,
    ) -> bool {
        // sing-box rules like `{"outbound": "any", "server": "local"}` only apply to internal
        // outbound address resolution, never regular client DNS queries.
        if self.has_outbound_cond || self.never_matches {
            return false;
        }
        let mut matched = true;
        let has_domain_cond = !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_subdomains.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty();
        if has_domain_cond {
            let d_ok = self.domains.contains(qname)
                || (!self.domain_suffixes.is_empty()
                    && matches_suffix_set(&self.domain_suffixes, qname))
                || (!self.domain_subdomains.is_empty()
                    && matches_strict_subdomain_set(&self.domain_subdomains, qname))
                || self
                    .domain_keywords
                    .iter()
                    .any(|kw| qname.contains(kw.as_str()))
                || self.domain_regexes.iter().any(|re| re.is_match(qname));
            if !d_ok {
                matched = false;
            }
        }
        if matched && !self.source_ip_cidrs.is_empty() {
            let src_ok = match client_ip.map(unwrap_v4_mapped) {
                Some(addr) => self.source_ip_cidrs.iter().any(|net| net.contains(&addr)),
                None => false,
            };
            if !src_ok {
                matched = false;
            }
        }
        if matched && !self.query_types.is_empty() && !self.query_types.contains(&qtype) {
            matched = false;
        }
        if matched && !self.rule_sets.is_empty() {
            let rs_ip = if self.rule_set_ip_cidr_match_source {
                client_ip.map(unwrap_v4_mapped)
            } else {
                None
            };
            let rs_ok = self.rule_sets.iter().any(|tag| {
                rule_sets
                    .get(tag)
                    .map(|rs| rs.matches(Some(qname), rs_ip, 0))
                    .unwrap_or(false)
            });
            if !rs_ok {
                matched = false;
            }
        }
        if self.invert { !matched } else { matched }
    }
}

struct CachedDnsReply {
    wire: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
}

type DnsCacheKey = (
    String,
    String,
    u16,
    Option<EdnsClientSubnet>,
    bool,
    Option<u32>,
);
type DnsCache = Mutex<LruCache<DnsCacheKey, CachedDnsReply>>;

/// Built-in DNS server with sing-box `dns.rules`, shared `.srs` `rule_set` matching,
/// rule-scoped FakeIP synthesis, bounded TTL LRU caching, EDNS0 Client Subnet (`client_subnet`),
/// and UDP/TCP/DoT/DoH/DoQ/DoH3 + `detour` upstreams.
pub struct DnsServer {
    listen_addr: Option<SocketAddr>,
    servers: Vec<NamedDnsServer>,
    servers_by_tag: HashMap<String, usize>,
    final_idx: usize,
    /// Optional server index selected by a legacy sing-box `{"outbound": "any", "server": "..."}` DNS rule.
    outbound_any_server_idx: Option<usize>,
    rules: Vec<CompiledDnsRule>,
    rule_sets: RuleSetMap,
    fakeip: Option<Arc<FakeIpPool>>,
    /// True only when `fakeip` is enabled and no explicit `dns.rules` or `fakeip` server exist,
    /// preserving backward compatibility with minimal configs.
    legacy_fakeip_all: bool,
    outbounds: Option<Weak<dyn OutboundLookup>>,
    default_mark: Option<u32>,
    default_strategy: Option<String>,
    default_client_subnet: Option<EdnsClientSubnet>,
    cache: Option<DnsCache>,
    forward_sem: Arc<Semaphore>,
    net_epoch: AtomicU32,
}

impl DnsServer {
    pub fn from_config(
        cfg: &DnsConfig,
        fakeip: Option<Arc<FakeIpPool>>,
        default_mark: Option<u32>,
    ) -> Result<Self> {
        Self::from_config_with_deps(
            cfg,
            fakeip,
            default_mark,
            Arc::new(RwLock::new(HashMap::new())),
            None,
        )
    }

    pub fn from_config_with_deps(
        cfg: &DnsConfig,
        fakeip: Option<Arc<FakeIpPool>>,
        default_mark: Option<u32>,
        rule_sets: RuleSetMap,
        outbounds: Option<Weak<dyn OutboundLookup>>,
    ) -> Result<Self> {
        let listen_addr = if let Some(port) = cfg.listen_port {
            let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
            let ip: IpAddr = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .with_context(|| format!("invalid dns listen ip '{host}'"))?;
            Some(SocketAddr::new(ip, port))
        } else {
            None
        };

        let mut servers = Vec::new();
        let mut servers_by_tag = HashMap::new();
        let mut has_explicit_fakeip_server = false;

        for (idx, srv_cfg) in cfg.servers.iter().enumerate() {
            let upstream = parse_dns_server_config(srv_cfg)?;
            let client_subnet = srv_cfg
                .client_subnet
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(parse_edns_client_subnet)
                .transpose()?;
            if matches!(upstream, DnsUpstream::FakeIp) {
                has_explicit_fakeip_server = true;
            }
            let trimmed_tag = srv_cfg.tag.trim();
            let tag = if trimmed_tag.is_empty() {
                format!("server-{idx}")
            } else {
                trimmed_tag.to_string()
            };
            let domain_resolver = srv_cfg
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server())
                .or_else(|| {
                    srv_cfg
                        .address_resolver
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_string);
            let domain_strategy = srv_cfg
                .domain_resolver
                .as_ref()
                .and_then(|r| r.strategy())
                .map(str::to_string);
            servers_by_tag.insert(tag.clone(), servers.len());
            servers.push(NamedDnsServer {
                tag,
                upstream,
                client_subnet,
                domain_resolver,
                domain_strategy,
            });
        }

        if servers.is_empty() {
            servers_by_tag.insert("default".to_string(), 0);
            servers.push(NamedDnsServer {
                tag: "default".to_string(),
                upstream: DnsUpstream::Udp {
                    target: TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
                    detour: None,
                },
                client_subnet: None,
                domain_resolver: None,
                domain_strategy: None,
            });
        }

        let final_idx = if let Some(final_tag) = cfg
            .final_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *servers_by_tag
                .get(final_tag)
                .ok_or_else(|| anyhow::anyhow!("DNS final server '{final_tag}' not found"))?
        } else {
            servers
                .iter()
                .position(|s| !matches!(s.upstream, DnsUpstream::FakeIp))
                .unwrap_or(0)
        };

        let mut rules = Vec::with_capacity(cfg.rules.len());
        let mut outbound_any_server_idx = None;
        for r in &cfg.rules {
            let compiled = CompiledDnsRule::compile(r)?;
            if let DnsRuleAction::Server(ref tag) = compiled.action
                && !servers_by_tag.contains_key(tag)
            {
                bail!("DNS rule references unknown server '{tag}'");
            }
            let is_route_action = r
                .action
                .as_deref()
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .is_none_or(|a| a.eq_ignore_ascii_case("route"));
            let has_other_predicates = !r.domain.0.is_empty()
                || !r.domain_suffix.0.is_empty()
                || !r.domain_keyword.0.is_empty()
                || !r.domain_regex.0.is_empty()
                || !r.source_ip_cidr.0.is_empty()
                || !r.rule_set.0.is_empty()
                || !r.query_type.0.is_empty();
            if outbound_any_server_idx.is_none()
                && !r.invert
                && is_route_action
                && !has_other_predicates
                && r.outbound.0.iter().any(|o| o.eq_ignore_ascii_case("any"))
                && let Some(tag) = r.server.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && let Some(&idx) = servers_by_tag.get(tag)
                && servers[idx].upstream.is_forwarding()
            {
                outbound_any_server_idx = Some(idx);
            }
            rules.push(compiled);
        }
        if has_explicit_fakeip_server && fakeip.is_none() {
            bail!(
                "DNS config declares a fakeip server, but FakeIP pool is disabled or not initialized"
            );
        }
        let legacy_fakeip_all = fakeip.is_some() && rules.is_empty() && !has_explicit_fakeip_server;
        let cache_cap = cfg
            .cache_capacity
            .filter(|&n| n > 0)
            .unwrap_or(DNS_CACHE_CAPACITY)
            .clamp(1, 65_536);
        let cache = if cfg.disable_cache {
            None
        } else {
            Some(Mutex::new(LruCache::new(
                NonZeroUsize::new(cache_cap).unwrap(),
            )))
        };
        let default_client_subnet = cfg
            .client_subnet
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_edns_client_subnet)
            .transpose()?;

        let default_strategy = cfg
            .strategy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_dns_strategy)
            .transpose()?;

        Ok(Self {
            listen_addr,
            servers,
            servers_by_tag,
            final_idx,
            outbound_any_server_idx,
            rules,
            rule_sets,
            fakeip,
            legacy_fakeip_all,
            outbounds,
            default_mark,
            default_strategy,
            default_client_subnet,
            cache,
            forward_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_FORWARDS)),
            net_epoch: AtomicU32::new(0),
        })
    }

    pub fn default_for_hijack(fakeip: Option<Arc<FakeIpPool>>, default_mark: Option<u32>) -> Self {
        let mut servers_by_tag = HashMap::new();
        servers_by_tag.insert("default".to_string(), 0);
        let legacy_fakeip_all = fakeip.is_some();
        Self {
            listen_addr: None,
            servers: vec![NamedDnsServer {
                tag: "default".to_string(),
                upstream: DnsUpstream::Udp {
                    target: TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
                    detour: None,
                },
                client_subnet: None,
                domain_resolver: None,
                domain_strategy: None,
            }],
            servers_by_tag,
            final_idx: 0,
            outbound_any_server_idx: None,
            rules: Vec::new(),
            rule_sets: Arc::new(RwLock::new(HashMap::new())),
            fakeip,
            legacy_fakeip_all,
            outbounds: None,
            default_mark,
            default_strategy: None,
            default_client_subnet: None,
            cache: Some(Mutex::new(LruCache::new(
                NonZeroUsize::new(DNS_CACHE_CAPACITY).unwrap(),
            ))),
            forward_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_FORWARDS)),
            net_epoch: AtomicU32::new(0),
        }
    }

    pub fn has_listener(&self) -> bool {
        self.listen_addr.is_some()
    }

    /// Invalidates cached DoQ/DoH3 QUIC connections and flushes the TTL response cache
    /// (preserving FakeIP mappings) after a host network/WAN change.
    pub fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, AtomicOrdering::AcqRel);
        invalidate_system_resolv_conf_cache();
        if let Some(cache) = &self.cache {
            cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        let Some(listen_addr) = self.listen_addr else {
            return Ok(());
        };
        let sock = Arc::new(
            UdpSocket::bind(listen_addr)
                .await
                .with_context(|| format!("bind DNS UDP {listen_addr}"))?,
        );
        log::info!(
            "DNS server listening on {} (servers={}, rules={}, fakeip={}, cache={}, mark={:?})",
            listen_addr,
            self.servers.len(),
            self.rules.len(),
            self.fakeip.is_some(),
            self.cache.is_some(),
            self.default_mark
        );

        let mut buf = vec![0u8; 4096];
        let task_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_FORWARDS * 2));
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    #[cfg(unix)]
                    if e.raw_os_error() == Some(9) {
                        // EBADF: listener socket closed permanently
                        return Err(e.into());
                    }
                    log::warn!("DNS UDP recv_from transient error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(task_permit) = Arc::clone(&task_sem).try_acquire_owned() else {
                if let Some((_, _, qend)) = parse_dns_question(&buf[..n]) {
                    let servfail = build_empty_rcode_response(&buf[..n], qend, RCODE_SERVFAIL);
                    let _ = sock.send_to(&servfail, peer).await;
                }
                continue;
            };
            let packet = buf[..n].to_vec();
            let this = Arc::clone(&self);
            let s = Arc::clone(&sock);
            tokio::spawn(async move {
                let _task_permit = task_permit;
                if let Some(reply) = this
                    .handle_query_with_client(&packet, Some(peer.ip()))
                    .await
                {
                    let wire = truncate_dns_reply_for_udp(&packet, &reply);
                    let _ = s.send_to(&wire, peer).await;
                }
            });
        }
    }

    pub async fn handle_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.handle_query_with_client(query, None).await
    }

    pub async fn handle_query_with_client(
        &self,
        query: &[u8],
        client_ip: Option<IpAddr>,
    ) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        // Drop DNS responses (QR=1) immediately — never forward responses to upstream servers.
        if (query[2] & 0x80) != 0 {
            return None;
        }
        // Reject unsupported OPCODEs (only standard QUERY = 0 is supported).
        if (query[2] & 0x78) != 0 {
            return Some(build_header_only_rcode_response(query, RCODE_NOTIMP));
        }
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount != 1 {
            return Some(build_header_only_rcode_response(query, RCODE_FORMERR));
        }
        let Some((qname, qtype, qclass, qend)) = parse_dns_question_any_class(query) else {
            return Some(build_header_only_rcode_response(query, RCODE_FORMERR));
        };
        if qclass != QCLASS_IN {
            return Some(build_empty_rcode_response(query, qend, RCODE_REFUSED));
        }

        // Legacy mode: fakeip enabled with no dns.rules and no explicit fakeip server.
        if self.legacy_fakeip_all
            && let Some(pool) = &self.fakeip
        {
            if self.default_strategy.as_deref() == Some("ipv4_only") && qtype == QTYPE_AAAA
                || self.default_strategy.as_deref() == Some("ipv6_only") && qtype == QTYPE_A
            {
                return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
            }
            if qtype == QTYPE_A {
                if let Some(ip) = pool.try_allocate_v4(&qname) {
                    return Some(build_fakeip_response(query, qend, QTYPE_A, &ip.octets()));
                }
                return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
            } else if qtype == QTYPE_AAAA {
                if let Some(ip) = pool.try_allocate_v6(&qname) {
                    return Some(build_fakeip_response(query, qend, QTYPE_AAAA, &ip.octets()));
                }
                return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
            }
        }

        // Select upstream server + rule modifiers via dns.rules -> final_server
        let norm_name = normalize_host(&qname);
        let mut chosen: Option<usize> = None;
        let mut rule_ecs: Option<EdnsClientSubnet> = None;
        let mut rule_disable_cache = false;
        let mut rule_rewrite_ttl: Option<u32> = None;
        let mut rule_strategy: Option<String> = None;
        {
            let rs_guard = self.rule_sets.read().unwrap_or_else(|e| e.into_inner());
            for rule in &self.rules {
                if rule.matches(&norm_name, qtype, client_ip, &rs_guard) {
                    match &rule.action {
                        DnsRuleAction::Reject { rcode, drop } => {
                            if *drop {
                                return None;
                            }
                            return Some(build_empty_rcode_response(query, qend, *rcode));
                        }
                        DnsRuleAction::Predefined { rcode, answers } => {
                            return Some(build_predefined_response(
                                query, qend, qtype, *rcode, answers,
                            ));
                        }
                        DnsRuleAction::Return => {
                            rule_ecs = rule.client_subnet.clone();
                            rule_disable_cache = rule.disable_cache;
                            rule_rewrite_ttl = rule.rewrite_ttl;
                            rule_strategy = rule.strategy.clone();
                            break;
                        }
                        DnsRuleAction::Server(tag) => {
                            if let Some(&idx) = self.servers_by_tag.get(tag) {
                                chosen = Some(idx);
                            }
                            rule_ecs = rule.client_subnet.clone();
                            rule_disable_cache = rule.disable_cache;
                            rule_rewrite_ttl = rule.rewrite_ttl;
                            rule_strategy = rule.strategy.clone();
                            break;
                        }
                    }
                }
            }
        }
        let server_idx = chosen.unwrap_or(self.final_idx);

        // Enforce per-rule or top-level DNS IP-family strategy (`ipv4_only` / `ipv6_only`).
        let effective_strategy = rule_strategy
            .as_deref()
            .or(self.default_strategy.as_deref());
        if (effective_strategy == Some("ipv4_only") && qtype == QTYPE_AAAA)
            || (effective_strategy == Some("ipv6_only") && qtype == QTYPE_A)
        {
            return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
        }

        let srv = self.servers.get(server_idx)?;
        let configured_ecs = rule_ecs
            .or_else(|| srv.client_subnet.clone())
            .or_else(|| self.default_client_subnet.clone());
        let edns_info = inspect_query_edns0(query);
        let (cache_ecs, inject_ecs, cacheable_ecs) = match edns_info.ecs {
            ClientQueryEcs::None => (configured_ecs.clone(), configured_ecs, true),
            ClientQueryEcs::Present(ecs) => (Some(ecs), None, true),
            ClientQueryEcs::Malformed => (None, None, false),
        };

        match &srv.upstream {
            DnsUpstream::FakeIp => {
                if let Some(pool) = &self.fakeip {
                    if qtype == QTYPE_A {
                        if let Some(ip) = pool.try_allocate_v4(&qname) {
                            return Some(build_fakeip_response(query, qend, QTYPE_A, &ip.octets()));
                        }
                    } else if qtype == QTYPE_AAAA
                        && let Some(ip) = pool.try_allocate_v6(&qname)
                    {
                        return Some(build_fakeip_response(query, qend, QTYPE_AAAA, &ip.octets()));
                    }
                }
                // Non-A/AAAA (or empty/invalid hostname) routed to fakeip returns empty NOERROR (NODATA)
                return Some(build_empty_rcode_response(query, qend, RCODE_NOERROR));
            }
            DnsUpstream::Rcode(rc) => {
                return Some(build_empty_rcode_response(query, qend, *rc));
            }
            _ => {}
        }

        // Cache lookup (bypass when disable_cache, RD=0, CD=1, DO=1, rewrite_ttl=0, or malformed OPT/ECS)
        let cache_eligible = !rule_disable_cache
            && rule_rewrite_ttl != Some(0)
            && edns_info.rd
            && !edns_info.cd
            && !edns_info.do_bit
            && cacheable_ecs;
        let cache_key = if cache_eligible {
            Some((
                srv.tag.clone(),
                norm_name,
                qtype,
                cache_ecs,
                edns_info.has_edns0,
                rule_rewrite_ttl,
            ))
        } else {
            None
        };
        if let (Some(cache), Some(key)) = (&self.cache, &cache_key)
            && let Ok(mut guard) = cache.lock()
            && let Some(hit) = guard.get(key)
        {
            let now = Instant::now();
            if now < hit.expires_at {
                let mut reply = hit.wire.clone();
                if reply.len() >= 2 {
                    reply[0] = query[0];
                    reply[1] = query[1];
                }
                // Preserve DNS 0x20 query QNAME casing in the Question section
                if reply.len() >= qend
                    && query.len() >= qend
                    && reply[12..qend].eq_ignore_ascii_case(&query[12..qend])
                {
                    reply[12..qend].copy_from_slice(&query[12..qend]);
                }
                let elapsed = now.saturating_duration_since(hit.inserted_at).as_secs();
                decrement_dns_ttls(&mut reply, elapsed.min(u32::MAX as u64) as u32);
                return Some(reply);
            }
            guard.pop(key);
        }

        let Ok(_permit) = self.forward_sem.try_acquire() else {
            return Some(build_empty_rcode_response(query, qend, RCODE_SERVFAIL));
        };
        let prev_stack = DNS_RESOLVE_STACK
            .try_with(Arc::clone)
            .unwrap_or_else(|_| Arc::new(Vec::new()));
        if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH || prev_stack.iter().any(|t| t == &srv.tag) {
            return Some(build_empty_rcode_response(query, qend, RCODE_SERVFAIL));
        }
        let mut next_stack = (*prev_stack).clone();
        next_stack.push(srv.tag.clone());
        let (wire_query, mut cache_key, synthesized_edns0): (std::borrow::Cow<'_, [u8]>, _, bool) =
            match &inject_ecs {
                Some(ecs) => match try_inject_edns0_client_subnet(query, ecs) {
                    Some(injected) => (
                        std::borrow::Cow::Owned(injected),
                        cache_key,
                        !edns_info.has_edns0,
                    ),
                    None => (std::borrow::Cow::Borrowed(query), None, false),
                },
                None => (std::borrow::Cow::Borrowed(query), cache_key, false),
            };
        let query_epoch = self.net_epoch.load(AtomicOrdering::Acquire);
        let mut reply = match DNS_RESOLVE_STACK
            .scope(
                Arc::new(next_stack),
                Box::pin(self.forward_to_upstream(
                    &srv.upstream,
                    srv.domain_resolver.as_deref(),
                    srv.domain_strategy.as_deref(),
                    &wire_query,
                    true,
                )),
            )
            .await
        {
            Ok(r) => r,
            Err(_) => {
                return Some(build_empty_rcode_response(query, qend, RCODE_SERVFAIL));
            }
        };

        // Check full 12-bit RCODE (including EDNS0 extended RCODE) before any OPT stripping so
        // BADVERS(16)/BADSIG(16)/BADTIME(19) never masquerade as NOERROR/NXDOMAIN in cache or
        // get corrupted into a false 4-bit RCODE when stripping synthesized EDNS0 OPT.
        let ext_rcode = extract_reply_edns_ext_rcode(&reply);
        if synthesized_edns0 {
            if ext_rcode.is_some_and(|e| e != 0) {
                return Some(build_empty_rcode_response(query, qend, RCODE_SERVFAIL));
            }
            if !strip_trailing_edns0_opt(&mut reply) {
                cache_key = None;
            }
        }

        if let Some(ttl) = rule_rewrite_ttl {
            rewrite_dns_ttls(&mut reply, ttl);
        }

        // Store cacheable responses (NOERROR / NXDOMAIN with ext_rcode == 0, non-truncated)
        // only if no network change flushed the cache while this upstream query was in flight.
        if let (Some(cache), Some(key)) = (&self.cache, cache_key)
            && reply.len() >= 12
            && reply.len() <= DNS_CACHE_MAX_REPLY_BYTES
        {
            let tc = (reply[2] & 0x02) != 0;
            let rcode = reply[3] & 0x0F;
            if !tc && ext_rcode == Some(0) && (rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN) {
                let raw_ttl =
                    rule_rewrite_ttl.unwrap_or_else(|| extract_dns_min_ttl(&reply).unwrap_or(30));
                let ttl_secs = if rcode == RCODE_NXDOMAIN {
                    raw_ttl.clamp(DNS_MIN_TTL_SECS, DNS_NXDOMAIN_MAX_TTL_SECS)
                } else {
                    raw_ttl.clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS)
                };
                if let Ok(mut guard) = cache.lock()
                    && self.net_epoch.load(AtomicOrdering::Acquire) == query_epoch
                {
                    let now = Instant::now();
                    guard.put(
                        key,
                        CachedDnsReply {
                            wire: reply.clone(),
                            inserted_at: now,
                            expires_at: now + Duration::from_secs(ttl_secs as u64),
                        },
                    );
                }
            }
        }

        Some(reply)
    }

    async fn resolve_upstream_target(
        &self,
        target: &TargetAddr,
        dr_tag: Option<&str>,
        dr_strat: Option<&str>,
    ) -> Result<TargetAddr> {
        let (Some(tag), TargetAddr::Domain(host, port)) = (dr_tag, target) else {
            return Ok(target.clone());
        };
        let ips = self.resolve_host(host, Some(tag), dr_strat).await?;
        let ip = ips.into_iter().next().ok_or_else(|| {
            anyhow::anyhow!("domain_resolver '{tag}' returned no IPs for '{host}'")
        })?;
        Ok(TargetAddr::Ip(SocketAddr::new(ip, *port)))
    }

    async fn forward_to_upstream(
        &self,
        upstream: &DnsUpstream,
        dr_tag: Option<&str>,
        dr_strat: Option<&str>,
        query: &[u8],
        tcp_fallback_on_tc: bool,
    ) -> Result<Vec<u8>> {
        let ob_lookup = self.outbounds.as_ref().and_then(Weak::upgrade);
        match upstream {
            DnsUpstream::Udp { target, detour } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                forward_udp_dns(
                    query,
                    &resolved,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    self.default_mark,
                    self.listen_addr,
                    tcp_fallback_on_tc,
                )
                .await
            }
            DnsUpstream::Tcp { target, detour } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                let stream = dial_dns_tcp(
                    &resolved,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    self.default_mark,
                    self.listen_addr,
                )
                .await?;
                forward_tcp_dns(stream, query).await
            }
            DnsUpstream::Dot {
                target,
                server_name,
                tls_cfg,
                detour,
            } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                let stream = dial_dns_tcp(
                    &resolved,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    self.default_mark,
                    self.listen_addr,
                )
                .await?;
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid DoT SNI '{server_name}'"))?;
                let tls =
                    tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, connector.connect(sni, stream))
                        .await
                        .context("DoT TLS handshake timeout")?
                        .context("DoT TLS handshake failed")?;
                forward_tcp_dns(Box::new(tls), query).await
            }
            DnsUpstream::Doh {
                target,
                host_header,
                server_name,
                path,
                tls_cfg,
                detour,
            } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                let stream = dial_dns_tcp(
                    &resolved,
                    detour.as_deref(),
                    ob_lookup.as_deref(),
                    self.default_mark,
                    self.listen_addr,
                )
                .await?;
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid DoH SNI '{server_name}'"))?;
                let tls =
                    tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, connector.connect(sni, stream))
                        .await
                        .context("DoH TLS handshake timeout")?
                        .context("DoH TLS handshake failed")?;
                forward_doh_http1(tls, host_header, path, query).await
            }
            DnsUpstream::Doq {
                target,
                server_name,
                quic_cfg,
                pool,
            } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                forward_doq_dns(
                    &resolved,
                    server_name,
                    quic_cfg,
                    pool,
                    &self.net_epoch,
                    self.default_mark,
                    self.listen_addr,
                    query,
                )
                .await
            }
            DnsUpstream::Doh3 {
                target,
                host_header,
                server_name,
                path,
                quic_cfg,
                pool,
            } => {
                let resolved = self
                    .resolve_upstream_target(target, dr_tag, dr_strat)
                    .await?;
                forward_doh3_dns(
                    &resolved,
                    host_header,
                    server_name,
                    path,
                    quic_cfg,
                    pool,
                    &self.net_epoch,
                    self.default_mark,
                    self.listen_addr,
                    query,
                )
                .await
            }
            DnsUpstream::Local => {
                let servers = read_system_resolv_conf_excluding(self.listen_addr);
                let deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
                let mut last_err = None;
                for (i, sa) in servers.iter().copied().enumerate() {
                    let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now())
                    else {
                        break;
                    };
                    let remaining_cnt = (servers.len() - i) as u32;
                    let per_attempt = (rem / remaining_cnt)
                        .max(Duration::from_millis(300))
                        .min(rem);
                    match forward_raw_udp_dns_timeout(query, sa, self.default_mark, per_attempt)
                        .await
                    {
                        Ok(resp) => {
                            if tcp_fallback_on_tc
                                && resp.len() >= 12
                                && (resp[2] & 0x02) != 0
                                && let Some(tcp_rem) =
                                    deadline.checked_duration_since(tokio::time::Instant::now())
                                && let Ok(tcp_resp) = forward_raw_tcp_dns_timeout(
                                    query,
                                    sa,
                                    self.default_mark,
                                    tcp_rem,
                                )
                                .await
                            {
                                return Ok(tcp_resp);
                            }
                            return Ok(resp);
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no local DNS resolvers available")))
            }
            DnsUpstream::FakeIp | DnsUpstream::Rcode(_) => {
                bail!("internal non-forwarding DNS upstream reached forwarder")
            }
        }
    }

    fn select_resolver_server_idx(
        &self,
        server_tag: Option<&str>,
        active_stack: &[String],
    ) -> Result<Option<usize>> {
        let is_fwd = |idx: usize| {
            self.servers
                .get(idx)
                .is_some_and(|s| s.upstream.is_forwarding())
        };
        let is_non_detour_fwd = |idx: usize| {
            self.servers
                .get(idx)
                .is_some_and(|s| s.upstream.is_forwarding() && !s.upstream.has_detour())
        };

        // Explicit `domain_resolver` tag: fail closed (never leak outside requested resolver)
        // and reject cycles via `active_stack` (depth bounded by `MAX_DNS_RESOLVE_DEPTH`).
        if let Some(tag) = server_tag.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(&idx) = self.servers_by_tag.get(tag) else {
                bail!("domain_resolver '{tag}' references unknown DNS server");
            };
            if !is_fwd(idx) {
                bail!(
                    "domain_resolver '{tag}' cannot use non-forwarding DNS server (fakeip/rcode)"
                );
            }
            if active_stack.iter().any(|t| t == tag) {
                bail!("DNS domain_resolver cycle detected at server '{tag}'");
            }
            return Ok(Some(idx));
        }

        // Implicit outbound/bootstrap resolution: honor `{"outbound": "any", "server": ...}`
        // if non-cyclic, then prefer non-detoured servers to avoid accidental recursion.
        if let Some(idx) = self.outbound_any_server_idx
            && is_fwd(idx)
        {
            let srv = &self.servers[idx];
            if !active_stack.iter().any(|t| t == &srv.tag) {
                return Ok(Some(idx));
            }
        }
        if is_non_detour_fwd(self.final_idx)
            && !active_stack
                .iter()
                .any(|t| t == &self.servers[self.final_idx].tag)
        {
            return Ok(Some(self.final_idx));
        }
        if let Some(idx) = self.servers.iter().position(|s| {
            s.upstream.is_forwarding()
                && !s.upstream.has_detour()
                && !active_stack.iter().any(|t| t == &s.tag)
        }) {
            return Ok(Some(idx));
        }
        Ok(None)
    }

    async fn resolve_server_qtype_raw(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        qtype: u16,
    ) -> Result<Vec<u8>> {
        let txid = next_dns_txid();
        let query = build_dns_query_packet(txid, host, qtype)?;

        let (cache_tag, upstream, srv_ecs, dr_tag, dr_strat) =
            match srv_idx.and_then(|i| self.servers.get(i)) {
                Some(srv) => (
                    srv.tag.as_str(),
                    &srv.upstream,
                    srv.client_subnet.clone(),
                    srv.domain_resolver.as_deref(),
                    srv.domain_strategy.as_deref(),
                ),
                None => ("__local__", &DnsUpstream::Local, None, None, None),
            };
        let effective_ecs = srv_ecs.or_else(|| self.default_client_subnet.clone());
        let has_edns0 = qtype == 65 || effective_ecs.is_some();
        let cache_key = (
            cache_tag.to_string(),
            normalize_host(host),
            qtype,
            effective_ecs.clone(),
            has_edns0,
            None,
        );

        if let Some(cache) = &self.cache
            && let Ok(mut guard) = cache.lock()
            && let Some(hit) = guard.get(&cache_key)
        {
            if Instant::now() < hit.expires_at {
                return Ok(hit.wire.clone());
            }
            guard.pop(&cache_key);
        }

        // Bypass `forward_sem` ONLY when already inside a nested `domain_resolver` / detour
        // resolution (`DNS_RESOLVE_STACK.len() > 1`: top-level `DomainResolver::resolve_domain`
        // and `lookup_ech_config` push 1 frame before calling here, while nested calls from
        // `handle_query_with_client` or recursive `resolve_domain` have >= 2 frames).
        let is_nested = DNS_RESOLVE_STACK.try_with(|s| s.len() > 1).unwrap_or(false);
        let _permit = if is_nested {
            None
        } else {
            Some(
                self.forward_sem
                    .try_acquire()
                    .map_err(|_| anyhow::anyhow!("DNS forward concurrency limit reached"))?,
            )
        };
        let (wire_query, cache_ok) = match &effective_ecs {
            Some(ecs) => match try_inject_edns0_client_subnet(&query, ecs) {
                Some(injected) => (injected, true),
                None => (query, false),
            },
            None => (query, true),
        };
        let query_epoch = self.net_epoch.load(AtomicOrdering::Acquire);
        let reply =
            Box::pin(self.forward_to_upstream(upstream, dr_tag, dr_strat, &wire_query, true))
                .await?;

        if cache_ok
            && let Some(cache) = &self.cache
            && reply.len() >= 12
            && reply.len() <= DNS_CACHE_MAX_REPLY_BYTES
        {
            let tc = (reply[2] & 0x02) != 0;
            let rcode = reply[3] & 0x0F;
            if !tc
                && extract_reply_edns_ext_rcode(&reply) == Some(0)
                && (rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN)
            {
                let raw_ttl = extract_dns_min_ttl(&reply).unwrap_or(30);
                let ttl_secs = if rcode == RCODE_NXDOMAIN {
                    raw_ttl.clamp(DNS_MIN_TTL_SECS, DNS_NXDOMAIN_MAX_TTL_SECS)
                } else {
                    raw_ttl.clamp(DNS_MIN_TTL_SECS, DNS_MAX_TTL_SECS)
                };
                if let Ok(mut guard) = cache.lock()
                    && self.net_epoch.load(AtomicOrdering::Acquire) == query_epoch
                {
                    let now = Instant::now();
                    guard.put(
                        cache_key,
                        CachedDnsReply {
                            wire: reply.clone(),
                            inserted_at: now,
                            expires_at: now + Duration::from_secs(ttl_secs as u64),
                        },
                    );
                }
            }
        }

        Ok(reply)
    }

    async fn resolve_server_qtype(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        qtype: u16,
    ) -> Result<Vec<IpAddr>> {
        let reply = self.resolve_server_qtype_raw(srv_idx, host, qtype).await?;
        Ok(extract_dns_answer_ips(&reply, qtype))
    }

    async fn resolve_dual_stack(
        &self,
        srv_idx: Option<usize>,
        host: &str,
        prefer_ipv6: bool,
    ) -> Result<Vec<IpAddr>> {
        let (first_qt, second_qt) = if prefer_ipv6 {
            (QTYPE_AAAA, QTYPE_A)
        } else {
            (QTYPE_A, QTYPE_AAAA)
        };
        let fut1 = self.resolve_server_qtype(srv_idx, host, first_qt);
        let fut2 = self.resolve_server_qtype(srv_idx, host, second_qt);
        tokio::pin!(fut1);
        tokio::pin!(fut2);

        let (res1, res2) = tokio::select! {
            r1 = &mut fut1 => {
                let r2 = if r1.as_ref().is_ok_and(|v| !v.is_empty()) {
                    match tokio::time::timeout(DNS_DUAL_STACK_GRACE, &mut fut2).await {
                        Ok(r) => r,
                        Err(_) => Ok(Vec::new()),
                    }
                } else {
                    fut2.await
                };
                (r1, r2)
            }
            r2 = &mut fut2 => {
                let r1 = if r2.as_ref().is_ok_and(|v| !v.is_empty()) {
                    match tokio::time::timeout(DNS_DUAL_STACK_GRACE, &mut fut1).await {
                        Ok(r) => r,
                        Err(_) => Ok(Vec::new()),
                    }
                } else {
                    fut1.await
                };
                (r1, r2)
            }
        };

        let mut out = Vec::new();
        let mut last_err = None;
        match res1 {
            Ok(ips) => out.extend(ips),
            Err(e) => last_err = Some(e),
        }
        match res2 {
            Ok(ips) => {
                for ip in ips {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
        if !out.is_empty() {
            Ok(out)
        } else if let Some(err) = last_err {
            Err(err)
        } else {
            bail!("no DNS records for '{host}'")
        }
    }
}

impl DomainResolver for DnsServer {
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        server_tag: Option<&'a str>,
        strategy: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let trimmed = host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let strat = strategy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .or_else(|| self.default_strategy.clone())
                .unwrap_or_else(|| "prefer_ipv4".to_string());

            if trimmed.eq_ignore_ascii_case("localhost") {
                return Ok(match strat.as_str() {
                    "ipv4_only" => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                    "ipv6_only" => vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
                    "prefer_ipv6" => {
                        vec![
                            IpAddr::V6(Ipv6Addr::LOCALHOST),
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                        ]
                    }
                    _ => vec![
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ],
                });
            }

            let prev_stack = DNS_RESOLVE_STACK
                .try_with(Arc::clone)
                .unwrap_or_else(|_| Arc::new(Vec::new()));
            if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH {
                bail!(
                    "DNS domain_resolver recursion depth limit ({MAX_DNS_RESOLVE_DEPTH}) exceeded for '{trimmed}'"
                );
            }

            let srv_idx = self.select_resolver_server_idx(server_tag, &prev_stack)?;
            let mut next_stack = (*prev_stack).clone();
            let chosen_tag = srv_idx
                .and_then(|i| self.servers.get(i))
                .map(|s| s.tag.clone())
                .unwrap_or_else(|| "__local__".to_string());
            next_stack.push(chosen_tag);

            DNS_RESOLVE_STACK
                .scope(Arc::new(next_stack), async {
                    match strat.as_str() {
                        "ipv4_only" => {
                            let ips = self.resolve_server_qtype(srv_idx, trimmed, QTYPE_A).await?;
                            if ips.is_empty() {
                                bail!("no IPv4 DNS records for '{trimmed}'");
                            }
                            Ok(ips)
                        }
                        "ipv6_only" => {
                            let ips = self
                                .resolve_server_qtype(srv_idx, trimmed, QTYPE_AAAA)
                                .await?;
                            if ips.is_empty() {
                                bail!("no IPv6 DNS records for '{trimmed}'");
                            }
                            Ok(ips)
                        }
                        "prefer_ipv6" => self.resolve_dual_stack(srv_idx, trimmed, true).await,
                        _ => self.resolve_dual_stack(srv_idx, trimmed, false).await,
                    }
                })
                .await
        })
    }

    fn lookup_ech_config<'a>(
        &'a self,
        domain: &'a str,
        server_tag: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let trimmed = domain
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
                return Ok(None);
            }
            let prev_stack = DNS_RESOLVE_STACK
                .try_with(Arc::clone)
                .unwrap_or_else(|_| Arc::new(Vec::new()));
            if prev_stack.len() >= MAX_DNS_RESOLVE_DEPTH {
                bail!("DNS ECH lookup recursion depth exceeded for '{trimmed}'");
            }
            let srv_idx = self.select_resolver_server_idx(server_tag, &prev_stack)?;
            let mut next_stack = (*prev_stack).clone();
            let chosen_tag = srv_idx
                .and_then(|i| self.servers.get(i))
                .map(|s| s.tag.clone())
                .unwrap_or_else(|| "__local__".to_string());
            next_stack.push(chosen_tag);

            let reply = DNS_RESOLVE_STACK
                .scope(
                    Arc::new(next_stack),
                    self.resolve_server_qtype_raw(srv_idx, trimmed, 65),
                )
                .await?;
            if reply.len() < 12 || (reply[2] & 0x80) == 0 {
                bail!("invalid DNS HTTPS response header for '{trimmed}'");
            }
            if (reply[2] & 0x02) != 0 {
                bail!("truncated (TC=1) DNS HTTPS response for '{trimmed}'");
            }
            let rcode = reply[3] & 0x0F;
            if rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN {
                bail!("DNS HTTPS lookup for '{trimmed}' failed with RCODE {rcode}");
            }
            Ok(extract_https_rr_ech_configs(&reply)
                .into_iter()
                .find(|wire| awgm_crypto::ech::select_ech_config(wire).is_ok()))
        })
    }
}

fn parse_qtype_name(raw: &str) -> Option<u16> {
    let s = raw.trim();
    if let Ok(n) = s.parse::<u16>() {
        return Some(n);
    }
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "NAPTR" => Some(35),
        "OPT" => Some(41),
        "DS" => Some(43),
        "SSHFP" => Some(44),
        "DNSKEY" => Some(48),
        "TLSA" => Some(52),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "ANY" => Some(255),
        "CAA" => Some(257),
        _ => None,
    }
}

fn parse_rcode_str(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "success" | "noerror" | "0" => RCODE_NOERROR,
        "format_error" | "formerr" | "1" => RCODE_FORMERR,
        "server_failure" | "servfail" | "2" => RCODE_SERVFAIL,
        "name_error" | "nxdomain" | "3" => RCODE_NXDOMAIN,
        "not_implemented" | "notimp" | "4" => RCODE_NOTIMP,
        _ => RCODE_REFUSED,
    }
}

fn validate_dns_token_chars(label: &str, s: &str) -> Result<()> {
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("invalid {label} '{s}'");
    }
    Ok(())
}

fn normalize_doh_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("/dns-query".to_string());
    }
    validate_dns_token_chars("DoH path", trimmed)?;
    if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

fn parse_host_port_default(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    validate_dns_token_chars("DNS server address", trimmed)?;
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in DNS server '{raw}'");
        };
        ipv6.parse::<Ipv6Addr>()
            .with_context(|| format!("invalid IPv6 address in DNS server '{raw}'"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .with_context(|| format!("invalid port in DNS server '{raw}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid DNS server authority '{raw}'");
        };
        if port == 0 {
            bail!("invalid port 0 in DNS server '{raw}'");
        }
        return Ok((ipv6.to_string(), port));
    }
    if trimmed.contains(['[', ']']) {
        bail!("invalid stray bracket in DNS server '{raw}'");
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        if default_port == 0 {
            bail!("invalid port 0 in DNS server '{raw}'");
        }
        return Ok((trimmed.to_string(), default_port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            bail!("invalid unbracketed IPv6 or host with ':' in DNS server '{raw}'");
        }
        if h.is_empty() {
            bail!("empty host in DNS server '{raw}'");
        }
        let port = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in DNS server '{raw}'"))?;
        if port == 0 {
            bail!("invalid port 0 in DNS server '{raw}'");
        }
        return Ok((h.to_string(), port));
    }
    if default_port == 0 {
        bail!("invalid port 0 in DNS server '{raw}'");
    }
    Ok((trimmed.to_string(), default_port))
}

fn parse_dns_server_config(cfg: &DnsServerConfig) -> Result<DnsUpstream> {
    let detour = cfg
        .detour
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tls_sni = cfg
        .tls
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .filter(|s| !s.is_empty());
    if let Some(ref sni) = tls_sni {
        validate_dns_token_chars("DNS TLS server_name", sni)?;
    }
    let tls_insecure = cfg.tls.as_ref().map(|t| t.insecure).unwrap_or(false);

    // sing-box 1.12 typed server format (`type` + `server` + `server_port`)
    if let Some(stype) = cfg
        .server_type
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        match stype.as_str() {
            "fakeip" => return Ok(DnsUpstream::FakeIp),
            "local" => return Ok(DnsUpstream::Local),
            "rcode" => {
                let code = cfg.address.as_deref().unwrap_or("refused");
                return Ok(DnsUpstream::Rcode(parse_rcode_str(code)));
            }
            "udp" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .unwrap_or("1.1.1.1")
                    .trim();
                let cleaned = raw.strip_prefix("udp://").unwrap_or(raw);
                let (h, p) = parse_host_port_default(cleaned, cfg.server_port.unwrap_or(53))?;
                return Ok(DnsUpstream::Udp {
                    target: TargetAddr::from_host_port(&h, p),
                    detour,
                });
            }
            "tcp" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .unwrap_or("1.1.1.1")
                    .trim();
                let cleaned = raw.strip_prefix("tcp://").unwrap_or(raw);
                let (h, p) = parse_host_port_default(cleaned, cfg.server_port.unwrap_or(53))?;
                return Ok(DnsUpstream::Tcp {
                    target: TargetAddr::from_host_port(&h, p),
                    detour,
                });
            }
            "tls" | "dot" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoT dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("tls://").unwrap_or(raw);
                let authority = cleaned.split('/').next().unwrap_or(cleaned);
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let tls_cfg = build_tls_client_config(&[], tls_insecure)?;
                return Ok(DnsUpstream::Dot {
                    target: TargetAddr::from_host_port(&h, p),
                    server_name: sni,
                    tls_cfg,
                    detour,
                });
            }
            "https" | "doh" => {
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoH dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("https://").unwrap_or(raw);
                let (authority, url_path) = match cleaned.find('/') {
                    Some(idx) => (&cleaned[..idx], Some(&cleaned[idx..])),
                    None => (cleaned, None),
                };
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
                let path_raw = cfg
                    .path
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or(url_path)
                    .unwrap_or("/dns-query");
                let path = normalize_doh_path(path_raw)?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let host_header = format_host_header(&sni, p, 443);
                validate_dns_token_chars("DoH Host header", &host_header)?;
                let tls_cfg = build_tls_client_config(&["http/1.1".to_string()], tls_insecure)?;
                return Ok(DnsUpstream::Doh {
                    target: TargetAddr::from_host_port(&h, p),
                    host_header,
                    server_name: sni,
                    path,
                    tls_cfg,
                    detour,
                });
            }
            "quic" | "doq" => {
                if detour.is_some() {
                    bail!("DoQ dns server '{}' does not support detour", cfg.tag);
                }
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoQ dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw.strip_prefix("quic://").unwrap_or(raw);
                let authority = cleaned.split('/').next().unwrap_or(cleaned);
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let quic_cfg =
                    build_quic_client_config_with_ca(&["doq".to_string()], tls_insecure, &[])?;
                return Ok(DnsUpstream::Doq {
                    target: TargetAddr::from_host_port(&h, p),
                    server_name: sni,
                    quic_cfg,
                    pool: new_quic_dns_pool(),
                });
            }
            "h3" | "doh3" => {
                if detour.is_some() {
                    bail!("DoH3 dns server '{}' does not support detour", cfg.tag);
                }
                let raw = cfg
                    .server
                    .as_deref()
                    .or(cfg.address.as_deref())
                    .ok_or_else(|| anyhow::anyhow!("DoH3 dns server '{}' missing server", cfg.tag))?
                    .trim();
                let cleaned = raw
                    .strip_prefix("h3://")
                    .or_else(|| raw.strip_prefix("https://"))
                    .unwrap_or(raw);
                let (authority, url_path) = match cleaned.find('/') {
                    Some(idx) => (&cleaned[..idx], Some(&cleaned[idx..])),
                    None => (cleaned, None),
                };
                let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
                let path_raw = cfg
                    .path
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .or(url_path)
                    .unwrap_or("/dns-query");
                let path = normalize_doh_path(path_raw)?;
                let sni = tls_sni.unwrap_or_else(|| h.clone());
                let host_header = format_host_header(&sni, p, 443);
                validate_dns_token_chars("DoH3 Host header", &host_header)?;
                let quic_cfg =
                    build_quic_client_config_with_ca(&["h3".to_string()], tls_insecure, &[])?;
                return Ok(DnsUpstream::Doh3 {
                    target: TargetAddr::from_host_port(&h, p),
                    host_header,
                    server_name: sni,
                    path,
                    quic_cfg,
                    pool: new_quic_dns_pool(),
                });
            }
            other => {
                bail!("unsupported DNS server type '{other}' for '{}'", cfg.tag);
            }
        }
    }

    // Legacy / URL address format (`udp://`, `tcp://`, `tls://`, `https://`, `local`, `fakeip`, `rcode://...`, or bare IP)
    let raw = cfg
        .address
        .as_deref()
        .or(cfg.server.as_deref())
        .unwrap_or("1.1.1.1")
        .trim();

    if raw.eq_ignore_ascii_case("fakeip") {
        return Ok(DnsUpstream::FakeIp);
    }
    if raw.eq_ignore_ascii_case("local") {
        return Ok(DnsUpstream::Local);
    }
    if raw
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"rcode://"))
    {
        return Ok(DnsUpstream::Rcode(parse_rcode_str(&raw[8..])));
    }
    if let Some(rest) = raw.strip_prefix("h3://") {
        if detour.is_some() {
            bail!("DoH3 dns server '{}' does not support detour", cfg.tag);
        }
        let (authority, url_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
        let path = normalize_doh_path(url_path)?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let host_header = format_host_header(&sni, p, 443);
        validate_dns_token_chars("DoH3 Host header", &host_header)?;
        let quic_cfg = build_quic_client_config_with_ca(&["h3".to_string()], tls_insecure, &[])?;
        return Ok(DnsUpstream::Doh3 {
            target: TargetAddr::from_host_port(&h, p),
            host_header,
            server_name: sni,
            path,
            quic_cfg,
            pool: new_quic_dns_pool(),
        });
    }
    if let Some(rest) = raw.strip_prefix("quic://") {
        if detour.is_some() {
            bail!("DoQ dns server '{}' does not support detour", cfg.tag);
        }
        let authority = rest.split('/').next().unwrap_or(rest);
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let quic_cfg = build_quic_client_config_with_ca(&["doq".to_string()], tls_insecure, &[])?;
        return Ok(DnsUpstream::Doq {
            target: TargetAddr::from_host_port(&h, p),
            server_name: sni,
            quic_cfg,
            pool: new_quic_dns_pool(),
        });
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        let (authority, url_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(443))?;
        let path = normalize_doh_path(url_path)?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let host_header = format_host_header(&sni, p, 443);
        validate_dns_token_chars("DoH Host header", &host_header)?;
        let tls_cfg = build_tls_client_config(&["http/1.1".to_string()], tls_insecure)?;
        return Ok(DnsUpstream::Doh {
            target: TargetAddr::from_host_port(&h, p),
            host_header,
            server_name: sni,
            path,
            tls_cfg,
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("tls://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let (h, p) = parse_host_port_default(authority, cfg.server_port.unwrap_or(853))?;
        let sni = tls_sni.unwrap_or_else(|| h.clone());
        let tls_cfg = build_tls_client_config(&[], tls_insecure)?;
        return Ok(DnsUpstream::Dot {
            target: TargetAddr::from_host_port(&h, p),
            server_name: sni,
            tls_cfg,
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("tcp://") {
        let (h, p) = parse_host_port_default(rest, cfg.server_port.unwrap_or(53))?;
        return Ok(DnsUpstream::Tcp {
            target: TargetAddr::from_host_port(&h, p),
            detour,
        });
    }
    if let Some(rest) = raw.strip_prefix("udp://") {
        let (h, p) = parse_host_port_default(rest, cfg.server_port.unwrap_or(53))?;
        return Ok(DnsUpstream::Udp {
            target: TargetAddr::from_host_port(&h, p),
            detour,
        });
    }
    if raw.contains("://") {
        bail!("unsupported DNS server scheme in '{raw}'");
    }
    let (h, p) = parse_host_port_default(raw, cfg.server_port.unwrap_or(53))?;
    Ok(DnsUpstream::Udp {
        target: TargetAddr::from_host_port(&h, p),
        detour,
    })
}

fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    let formatted = if clean.parse::<Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        clean.to_string()
    };
    if port == default_port {
        formatted
    } else {
        format!("{formatted}:{port}")
    }
}

fn is_self_dns_resolver(sa: SocketAddr, listen_addr: Option<SocketAddr>) -> bool {
    let Some(listen) = listen_addr else {
        return false;
    };
    if sa.port() != listen.port() {
        return false;
    }
    let sa_ip = normalize_ip_addr(sa).ip();
    let listen_ip = normalize_ip_addr(listen).ip();
    if sa_ip == listen_ip {
        return true;
    }
    match listen_ip {
        IpAddr::V4(v4) if v4.is_unspecified() => {
            sa_ip.is_ipv4() && (is_loopback_ip(sa_ip) || sa_ip.is_unspecified())
        }
        IpAddr::V6(v6) if v6.is_unspecified() => is_loopback_ip(sa_ip) || sa_ip.is_unspecified(),
        IpAddr::V4(v4) if v4.is_loopback() => sa_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(v6) if v6.is_loopback() => sa_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => false,
    }
}

type ResolvCache = (Instant, Vec<SocketAddr>);
static SYSTEM_RESOLV_CACHE: std::sync::OnceLock<Mutex<Option<ResolvCache>>> =
    std::sync::OnceLock::new();

fn invalidate_system_resolv_conf_cache() {
    if let Some(lock) = SYSTEM_RESOLV_CACHE.get() {
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn read_raw_resolv_conf_servers() -> Vec<SocketAddr> {
    const RESOLV_CACHE_TTL: Duration = Duration::from_secs(5);
    let lock = SYSTEM_RESOLV_CACHE.get_or_init(|| Mutex::new(None));
    let now = Instant::now();
    if let Some((ts, cached)) = lock.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && now.saturating_duration_since(*ts) < RESOLV_CACHE_TTL
    {
        return cached.clone();
    }
    let mut raw = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(token) = rest.split_whitespace().next()
                && let Ok(ip) = token.parse::<IpAddr>()
            {
                let sa = SocketAddr::new(ip, 53);
                if !raw.contains(&sa) {
                    raw.push(sa);
                }
            }
        }
    }
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = Some((now, raw.clone()));
    raw
}

fn read_system_resolv_conf_info(listen_addr: Option<SocketAddr>) -> (Vec<SocketAddr>, bool) {
    let mut out = Vec::new();
    let mut references_self = false;
    for sa in read_raw_resolv_conf_servers() {
        if is_self_dns_resolver(sa, listen_addr) {
            references_self = true;
        } else if !out.contains(&sa) {
            out.push(sa);
        }
    }
    #[cfg(unix)]
    if out.is_empty() {
        let listens_loopback_53 = is_self_dns_resolver(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
            listen_addr,
        ) || is_self_dns_resolver(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53),
            listen_addr,
        );
        if listens_loopback_53 {
            references_self = true;
        }
    }
    if out.is_empty() {
        out.push("1.1.1.1:53".parse().unwrap());
    }
    (out, references_self)
}

fn read_system_resolv_conf_excluding(listen_addr: Option<SocketAddr>) -> Vec<SocketAddr> {
    read_system_resolv_conf_info(listen_addr).0
}

#[cfg(target_os = "linux")]
fn apply_mark(sock: &Socket, mark: Option<u32>) -> std::io::Result<()> {
    if let Some(m) = mark
        && m != 0
    {
        sock.set_mark(m)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_mark(_sock: &Socket, _mark: Option<u32>) -> std::io::Result<()> {
    Ok(())
}

async fn resolve_dns_target(
    target: &TargetAddr,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
) -> Result<Vec<SocketAddr>> {
    match target {
        TargetAddr::Ip(sa) => Ok(vec![*sa]),
        TargetAddr::Domain(host, port) => {
            let clean = host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, *port)]);
            }
            if clean.eq_ignore_ascii_case("localhost") {
                return Ok(vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), *port),
                ]);
            }
            // Prefer pure-Rust UDP A-then-AAAA resolution via /etc/resolv.conf under a shared
            // deadline before OS getaddrinfo, avoiding musl EAI_AGAIN on AAAA timeout.
            let deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
            let (resolvers, references_self) = read_system_resolv_conf_info(listen_addr);
            for qtype in [QTYPE_A, QTYPE_AAAA] {
                for sa in &resolvers {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let per_try = (deadline - now).min(Duration::from_secs(2));
                    let txid = next_dns_txid();
                    if let Ok(q) = build_dns_query_packet(txid, clean, qtype) {
                        let mark = if is_loopback_ip(sa.ip()) {
                            None
                        } else {
                            default_mark
                        };
                        if let Ok(resp) = forward_raw_udp_dns_timeout(&q, *sa, mark, per_try).await
                        {
                            let resp = if (resp[2] & 0x02) != 0 {
                                let tcp_rem =
                                    deadline.saturating_duration_since(tokio::time::Instant::now());
                                if !tcp_rem.is_zero() {
                                    forward_raw_tcp_dns_timeout(
                                        &q,
                                        *sa,
                                        mark,
                                        tcp_rem.min(Duration::from_secs(2)),
                                    )
                                    .await
                                    .unwrap_or(resp)
                                } else {
                                    resp
                                }
                            } else {
                                resp
                            };
                            let ips = extract_dns_answer_ips(&resp, qtype);
                            if !ips.is_empty() {
                                return Ok(ips
                                    .into_iter()
                                    .map(|ip| SocketAddr::new(ip, *port))
                                    .collect());
                            }
                        }
                    }
                }
            }
            if references_self {
                bail!(
                    "failed to resolve DNS upstream {host}:{port} via non-self resolvers (OS fallback skipped to prevent port-53 self-loop)"
                );
            }
            let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                bail!("resolve DNS upstream host timeout");
            };
            let mut addrs: Vec<SocketAddr> = tokio::time::timeout(rem, lookup_host((clean, *port)))
                .await
                .context("resolve DNS upstream host timeout")?
                .with_context(|| format!("resolve DNS upstream host {host}:{port}"))?
                .collect();
            if addrs.is_empty() {
                bail!("no IP addresses for DNS upstream {host}:{port}");
            }
            addrs.sort_by_key(|a| a.is_ipv6());
            Ok(addrs)
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn normalize_ip_addr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

fn dns_sender_matches(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_ip_addr(*got) == normalize_ip_addr(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

fn decode_dns_question_raw(pkt: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    if pkt.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = Vec::new();
    let mut jumped = false;
    let mut end_pos = 0usize;
    let mut hops = 0usize;
    loop {
        if pos >= pkt.len() || hops > 64 {
            return None;
        }
        let len = pkt[pos] as usize;
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | (pkt[pos + 1] as usize);
            if ptr < 12 || ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        // RFC 1035 §2.3.4: max label length is 63 and total wire QNAME <= 255 bytes (incl. root 0).
        if (len & 0xC0) != 0 || pos + 1 + len > pkt.len() || name.len() + 1 + len >= 255 {
            return None;
        }
        // Encode length-prefixed wire labels (never joining with '.') so literal dots inside
        // a label cannot be conflated with label boundaries.
        name.push(len as u8);
        for &b in &pkt[pos + 1..pos + 1 + len] {
            name.push(b.to_ascii_lowercase());
        }
        pos += 1 + len;
    }
    if end_pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[end_pos], pkt[end_pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[end_pos + 2], pkt[end_pos + 3]]);
    Some((name, qtype, qclass))
}

fn is_valid_dns_reply(query: &[u8], resp: &[u8]) -> bool {
    if query.len() < 12 || resp.len() < 12 {
        return false;
    }
    if resp[..2] != query[..2] || (resp[2] & 0x80) == 0 || (resp[2] & 0x78) != (query[2] & 0x78) {
        return false;
    }
    let q_qd = u16::from_be_bytes([query[4], query[5]]);
    let r_qd = u16::from_be_bytes([resp[4], resp[5]]);
    if q_qd != 1 {
        return false;
    }
    let rcode = resp[3] & 0x0F;
    if r_qd == 0 {
        return rcode != RCODE_NOERROR && rcode != RCODE_NXDOMAIN;
    }
    if r_qd != 1 {
        return false;
    }
    let (Some((qn, qt, qc)), Some((rn, rt, rc))) = (
        decode_dns_question_raw(query),
        decode_dns_question_raw(resp),
    ) else {
        return false;
    };
    if qt != rt || qc != rc || qn != rn {
        return false;
    }
    true
}

async fn dial_dns_tcp(
    target: &TargetAddr,
    detour: Option<&str>,
    outbounds: Option<&dyn OutboundLookup>,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
) -> Result<ProxyStream> {
    if let Some(detour_tag) = detour {
        let lookup = outbounds.ok_or_else(|| {
            anyhow::anyhow!("DNS detour '{detour_tag}' configured without outbound registry")
        })?;
        let ob = lookup
            .get_outbound(detour_tag)
            .ok_or_else(|| anyhow::anyhow!("DNS detour outbound '{detour_tag}' not found"))?;
        return tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, ob.dial_tcp(target))
            .await
            .with_context(|| format!("DNS detour '{detour_tag}' TCP dial timeout"))?;
    }

    let addrs = resolve_dns_target(target, default_mark, listen_addr).await?;
    let deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
    let mut last_err = None;
    for (i, sa) in addrs.iter().copied().enumerate() {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        let remaining_cnt = (addrs.len() - i) as u32;
        let per_attempt = (rem / remaining_cnt)
            .max(Duration::from_millis(300))
            .min(rem);
        let domain = if sa.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        if !is_loopback_ip(sa.ip()) {
            apply_mark(&sock, default_mark)?;
        }
        let _ = sock.set_nodelay(true);
        let std_sock: std::net::TcpStream = sock.into();
        let tokio_sock = TcpSocket::from_std_stream(std_sock);
        match tokio::time::timeout(per_attempt, tokio_sock.connect(sa)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream) as ProxyStream);
            }
            Ok(Err(e)) => last_err = Some(e.into()),
            Err(_) => last_err = Some(anyhow::anyhow!("DNS TCP connect timeout to {sa}")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DNS TCP dial failed for {target}")))
}

async fn forward_tcp_dns(mut stream: ProxyStream, query: &[u8]) -> Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        bail!("DNS query exceeds u16::MAX");
    }
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await?;
        let resp_len = u16::from_be_bytes(len_b) as usize;
        if resp_len < 12 {
            bail!("short TCP DNS response ({resp_len} bytes)");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        if !is_valid_dns_reply(query, &resp) {
            bail!("TCP DNS invalid response or transaction ID mismatch");
        }
        Ok(resp)
    })
    .await
    .context("TCP/DoT DNS timeout")?
}

async fn forward_doh_http1<S>(
    mut stream: S,
    host_header: &str,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req_head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        query.len()
    );
    tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
        stream.write_all(req_head.as_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut buf = Vec::with_capacity(1024);
        let mut hdr_tmp = vec![0u8; 2048];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > MAX_DOH_HEADER_BYTES {
                bail!("DoH HTTP response headers exceeded {MAX_DOH_HEADER_BYTES} bytes");
            }
            let n = stream.read(&mut hdr_tmp).await?;
            if n == 0 {
                bail!("DoH connection closed before HTTP headers completed");
            }
            buf.extend_from_slice(&hdr_tmp[..n]);
        };

        let head_str = std::str::from_utf8(&buf[..header_end])
            .context("DoH response headers not valid UTF-8")?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code != 200 {
            bail!("DoH server returned HTTP {status_code}");
        }

        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }

        let mut body = buf[header_end + 4..].to_vec();
        // RFC 9112 §6.3: Transfer-Encoding takes precedence over Content-Length.
        if chunked {
            body = read_http_chunked_body(&mut stream, body).await?;
        } else if let Some(cl) = content_len {
            if cl > MAX_DOH_BODY_BYTES {
                bail!("DoH Content-Length {cl} exceeds limit");
            }
            while body.len() < cl {
                let mut tmp = vec![0u8; (cl - body.len()).min(4096)];
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("truncated DoH response body");
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(cl);
        } else {
            let mut tmp = vec![0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if body.len().saturating_add(n) > MAX_DOH_BODY_BYTES {
                    bail!("DoH response body exceeded {MAX_DOH_BODY_BYTES} bytes");
                }
                body.extend_from_slice(&tmp[..n]);
            }
        }

        if !is_valid_dns_reply(query, &body) {
            bail!("DoH DNS response invalid or transaction ID mismatch");
        }
        Ok(body)
    })
    .await
    .context("DoH request timeout")?
}

async fn read_http_chunked_body<S>(stream: &mut S, mut raw: Vec<u8>) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut tmp = vec![0u8; 4096];
    loop {
        match try_decode_http_chunked(&raw)? {
            Some(decoded) => return Ok(decoded),
            None => {
                if raw.len() > MAX_DOH_BODY_BYTES * 2 {
                    bail!("chunked DoH wire buffer exceeded limit");
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("truncated chunked DoH response at EOF");
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }
    }
}

/// Attempts to decode a complete HTTP/1.1 chunked body from `raw`.
/// Returns `Ok(Some(decoded))` once the terminating `0\r\n...\r\n` chunk is complete,
/// `Ok(None)` if more bytes are needed, or `Err` on malformed/oversized framing.
fn try_decode_http_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .context("invalid chunk size UTF-8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .with_context(|| format!("invalid hex chunk size '{size_line}'"))?;
        if chunk_len > MAX_DOH_BODY_BYTES {
            bail!("chunked DoH chunk size {chunk_len} exceeds limit");
        }
        pos += rel_end + 2;
        if chunk_len == 0 {
            // Require either immediate `\r\n` (no trailers) or trailer block ending in `\r\n\r\n`
            if raw[pos..].starts_with(b"\r\n") || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(Some(out));
            }
            return Ok(None);
        }
        let Some(data_end) = pos.checked_add(chunk_len) else {
            bail!("chunked DoH offset overflow");
        };
        let Some(frame_end) = data_end.checked_add(2) else {
            bail!("chunked DoH offset overflow");
        };
        if frame_end > raw.len() {
            return Ok(None);
        }
        if &raw[data_end..frame_end] != b"\r\n" {
            bail!("malformed chunked DoH body (missing trailing CRLF)");
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_BODY_BYTES {
            bail!("chunked DoH body exceeds limit");
        }
        out.extend_from_slice(&raw[pos..data_end]);
        pos = frame_end;
    }
}

#[allow(clippy::too_many_arguments)]
async fn get_or_connect_quic_dns(
    target: &TargetAddr,
    server_name: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
    is_h3: bool,
) -> Result<Arc<QuicDnsConn>> {
    // Fast path: check cached connection without taking the async dial lock.
    {
        let dial_epoch = net_epoch.load(AtomicOrdering::Acquire);
        let mut guard = pool.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref() {
            if cached.epoch == dial_epoch && cached.conn.close_reason().is_none() {
                return Ok(Arc::clone(cached));
            }
            let _ = guard.take();
        }
    }

    // Enforce a single shared deadline across dial-lock wait, DNS target resolution, QUIC
    // handshake across candidate IPs, and DoH3 control-stream setup so unreachable DoQ/DoH3
    // servers never serialize waiters for minutes.
    let dial_deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
    let _dial_guard = tokio::time::timeout_at(dial_deadline, pool.dial_mu.lock())
        .await
        .context("QUIC DNS dial queue timeout")?;
    let dial_epoch = net_epoch.load(AtomicOrdering::Acquire);
    {
        let mut guard = pool.conn.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = guard.as_ref() {
            if cached.epoch == dial_epoch && cached.conn.close_reason().is_none() {
                return Ok(Arc::clone(cached));
            }
            let _ = guard.take();
        }
    }

    let addrs = tokio::time::timeout_at(
        dial_deadline,
        resolve_dns_target(target, default_mark, listen_addr),
    )
    .await
    .context("QUIC DNS target resolve timeout")??;
    let sni_clean = server_name.trim_start_matches('[').trim_end_matches(']');
    let mut transport = quinn::TransportConfig::default();
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    let mut client_cfg = quinn::ClientConfig::new(Arc::clone(quic_cfg));
    client_cfg.transport_config(Arc::new(transport));

    let mut last_err = None;
    let total_addrs = addrs.len();
    for (idx, sa) in addrs.into_iter().enumerate() {
        let Some(rem_total) = dial_deadline.checked_duration_since(tokio::time::Instant::now())
        else {
            last_err = Some(anyhow::anyhow!("QUIC DNS handshake timeout"));
            break;
        };
        let rem_addrs = (total_addrs - idx) as u32;
        let per_addr_budget = (rem_total / rem_addrs)
            .max(Duration::from_millis(500))
            .min(rem_total);
        let addr_deadline = tokio::time::Instant::now() + per_addr_budget;
        let domain = if sa.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let s2 = match Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        if let Err(e) = s2.set_nonblocking(true) {
            last_err = Some(e.into());
            continue;
        }
        if !is_loopback_ip(sa.ip())
            && let Err(e) = apply_mark(&s2, default_mark)
        {
            last_err = Some(e.into());
            continue;
        }
        let bind_addr: SocketAddr = if sa.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        if let Err(e) = s2.bind(&bind_addr.into()) {
            last_err = Some(e.into());
            continue;
        }
        let std_udp: std::net::UdpSocket = s2.into();
        let ep_cfg = match awgm_crypto::quic_crypto::new_pure_endpoint_config() {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let endpoint =
            match quinn::Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime)) {
                Ok(ep) => ep,
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            };
        let connecting = match endpoint.connect_with(client_cfg.clone(), sa, sni_clean) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e.into());
                continue;
            }
        };
        match tokio::time::timeout_at(addr_deadline, connecting).await {
            Ok(Ok(conn)) => {
                // RFC 9114 §6.2.1: client MUST open an HTTP/3 unidirectional control stream and
                // send an initial SETTINGS frame, and MUST keep the stream open for the lifetime
                // of the connection (closing it triggers H3_CLOSED_CRITICAL_STREAM).
                let h3_ctrl = if is_h3 {
                    match tokio::time::timeout_at(addr_deadline, async {
                        let mut ctrl = conn.open_uni().await.context("DoH3 open_uni failed")?;
                        // Stream type 0x00 (Control), Frame type 0x04 (SETTINGS), len 0x00
                        ctrl.write_all(&[0x00, 0x04, 0x00])
                            .await
                            .context("DoH3 control SETTINGS write failed")?;
                        Ok::<quinn::SendStream, anyhow::Error>(ctrl)
                    })
                    .await
                    {
                        Ok(Ok(ctrl)) => Some(ctrl),
                        Ok(Err(e)) => {
                            conn.close(0u32.into(), b"h3 ctrl init failed");
                            last_err = Some(e);
                            continue;
                        }
                        Err(_) => {
                            conn.close(0u32.into(), b"h3 ctrl timeout");
                            last_err = Some(anyhow::anyhow!("DoH3 control stream timeout"));
                            continue;
                        }
                    }
                } else {
                    None
                };

                let mut guard = pool.conn.lock().unwrap_or_else(|e| e.into_inner());
                let cur_epoch = net_epoch.load(AtomicOrdering::Acquire);
                if let Some(existing) = guard.as_ref()
                    && existing.epoch == cur_epoch
                    && existing.conn.close_reason().is_none()
                {
                    conn.close(0u32.into(), b"superseded");
                    return Ok(Arc::clone(existing));
                }
                let qconn = Arc::new(QuicDnsConn {
                    epoch: dial_epoch,
                    _endpoint: endpoint,
                    conn,
                    _h3_ctrl: h3_ctrl,
                });
                if cur_epoch == dial_epoch {
                    *guard = Some(Arc::clone(&qconn));
                } else if guard.as_ref().is_some_and(|c| c.epoch != cur_epoch) {
                    let _ = guard.take();
                }
                return Ok(qconn);
            }
            Ok(Err(e)) => last_err = Some(e.into()),
            Err(_) => last_err = Some(anyhow::anyhow!("QUIC DNS handshake timeout to {sa}")),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("QUIC DNS connect failed for {target}")))
}

async fn evict_quic_dns_conn(pool: &QuicDnsPool, failed_stable_id: usize) {
    let mut guard = pool.conn.lock().unwrap_or_else(|e| e.into_inner());
    if guard
        .as_ref()
        .is_some_and(|c| c.conn.stable_id() == failed_stable_id)
    {
        // Only detach from pool; healthy concurrent in-flight queries holding `Arc<QuicDnsConn>`
        // keep `_h3_ctrl` and `conn` alive until they complete, then `Drop` closes cleanly.
        let _ = guard.take();
    }
}

enum QuicDnsErr {
    Transport(anyhow::Error),
    App(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
async fn forward_doq_dns(
    target: &TargetAddr,
    server_name: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
    query: &[u8],
) -> Result<Vec<u8>> {
    if query.len() < 12 || query.len() > u16::MAX as usize {
        bail!("invalid DoQ query length ({} bytes)", query.len());
    }
    // RFC 9250 §4.2.1: Message ID MUST be set to 0 on the wire for DoQ queries.
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&query[2..]);

    let mut last_err = None;
    for attempt in 0..2 {
        let qconn = get_or_connect_quic_dns(
            target,
            server_name,
            quic_cfg,
            pool,
            net_epoch,
            default_mark,
            listen_addr,
            false,
        )
        .await?;
        let stable_id = qconn.conn.stable_id();
        let res: std::result::Result<Vec<u8>, QuicDnsErr> =
            match tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
                let (mut send, mut recv) = qconn
                    .conn
                    .open_bi()
                    .await
                    .context("DoQ open_bi failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.write_all(&frame)
                    .await
                    .context("DoQ write failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.finish()
                    .context("DoQ finish failed")
                    .map_err(QuicDnsErr::Transport)?;

                let mut len_b = [0u8; 2];
                recv.read_exact(&mut len_b)
                    .await
                    .context("DoQ read length prefix failed")
                    .map_err(QuicDnsErr::Transport)?;
                let resp_len = u16::from_be_bytes(len_b) as usize;
                if !(12..=MAX_DOH_BODY_BYTES).contains(&resp_len) {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "invalid DoQ response length ({resp_len} bytes)"
                    )));
                }
                let mut resp = vec![0u8; resp_len];
                recv.read_exact(&mut resp)
                    .await
                    .context("DoQ read response body failed")
                    .map_err(QuicDnsErr::Transport)?;
                if resp[..2] != [0, 0] && resp[..2] != query[..2] {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoQ response transaction ID mismatch"
                    )));
                }
                resp[0] = query[0];
                resp[1] = query[1];
                if !is_valid_dns_reply(query, &resp) {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoQ response failed DNS question/opcode validation"
                    )));
                }
                Ok(resp)
            })
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(QuicDnsErr::Transport(anyhow::anyhow!(
                    "DoQ request timeout"
                ))),
            };

        match res {
            Ok(reply) => return Ok(reply),
            Err(QuicDnsErr::App(e)) => return Err(e),
            Err(QuicDnsErr::Transport(e)) => {
                evict_quic_dns_conn(pool, stable_id).await;
                last_err = Some(e);
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoQ request failed")))
}

#[allow(clippy::too_many_arguments)]
async fn forward_doh3_dns(
    target: &TargetAddr,
    host_header: &str,
    server_name: &str,
    path: &str,
    quic_cfg: &Arc<dyn quinn::crypto::ClientConfig>,
    pool: &QuicDnsPool,
    net_epoch: &AtomicU32,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
    query: &[u8],
) -> Result<Vec<u8>> {
    if query.len() < 12 || query.len() > MAX_DOH_BODY_BYTES {
        bail!("invalid DoH3 query length ({} bytes)", query.len());
    }
    // RFC 8484 §4.1: set DNS ID = 0 for HTTP cache friendliness, then restore client TXID on reply.
    let mut wire_q = query.to_vec();
    wire_q[0] = 0;
    wire_q[1] = 0;
    let h3_req = encode_doh3_request(host_header, path, &wire_q);

    let mut last_err = None;
    for attempt in 0..2 {
        let qconn = get_or_connect_quic_dns(
            target,
            server_name,
            quic_cfg,
            pool,
            net_epoch,
            default_mark,
            listen_addr,
            true,
        )
        .await?;
        let stable_id = qconn.conn.stable_id();
        let res: std::result::Result<Vec<u8>, QuicDnsErr> =
            match tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, async {
                let (mut send, mut recv) = qconn
                    .conn
                    .open_bi()
                    .await
                    .context("DoH3 open_bi failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.write_all(&h3_req)
                    .await
                    .context("DoH3 write failed")
                    .map_err(QuicDnsErr::Transport)?;
                send.finish()
                    .context("DoH3 finish failed")
                    .map_err(QuicDnsErr::Transport)?;

                let raw = recv
                    .read_to_end(MAX_DOH_BODY_BYTES + MAX_DOH_HEADER_BYTES)
                    .await
                    .context("DoH3 read response failed")
                    .map_err(QuicDnsErr::Transport)?;
                let mut body = parse_doh3_response(&raw).map_err(QuicDnsErr::App)?;
                if body.len() < 12 {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoH3 invalid DNS response"
                    )));
                }
                if body[..2] != [0, 0] && body[..2] != query[..2] {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoH3 DNS response transaction ID mismatch"
                    )));
                }
                body[0] = query[0];
                body[1] = query[1];
                if !is_valid_dns_reply(query, &body) {
                    return Err(QuicDnsErr::App(anyhow::anyhow!(
                        "DoH3 DNS response failed question/opcode validation"
                    )));
                }
                Ok(body)
            })
            .await
            {
                Ok(inner) => inner,
                Err(_) => Err(QuicDnsErr::Transport(anyhow::anyhow!(
                    "DoH3 request timeout"
                ))),
            };

        match res {
            Ok(reply) => return Ok(reply),
            Err(QuicDnsErr::App(e)) => return Err(e),
            Err(QuicDnsErr::Transport(e)) => {
                evict_quic_dns_conn(pool, stable_id).await;
                last_err = Some(e);
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoH3 request failed")))
}

pub(crate) fn h3_push_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&(((v as u16) | 0x4000).to_be_bytes()));
    } else if v < (1 << 30) {
        out.extend_from_slice(&(((v as u32) | 0x8000_0000).to_be_bytes()));
    } else {
        out.extend_from_slice(&((v | 0xC000_0000_0000_0000).to_be_bytes()));
    }
}

fn h3_read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | (b as u64);
    }
    Some((v, len))
}

fn qpack_push_int(out: &mut Vec<u8>, prefix_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_pref = (1usize << prefix_bits) - 1;
    if val < max_pref {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_pref as u8));
    val -= max_pref;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn qpack_push_str_plain(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    qpack_push_int(out, 0x00, 7, bytes.len());
    out.extend_from_slice(bytes);
}

fn qpack_push_literal(out: &mut Vec<u8>, name_lower: &str, val: &str) {
    let nb = name_lower.as_bytes();
    // RFC 9204 §4.5.6: Literal Field Line with Literal Name (`001` N=0 H=0 NameLen(3+))
    qpack_push_int(out, 0x20, 3, nb.len());
    out.extend_from_slice(nb);
    qpack_push_str_plain(out, val);
}

fn qpack_read_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let max_pref = (1usize << prefix_bits) - 1;
    let mut val = (data[*pos] as usize) & max_pref;
    *pos += 1;
    if val < max_pref {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift >= 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize).checked_shl(shift)?)?;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn qpack_decode_huffman_digits(src: &[u8]) -> Option<String> {
    // RFC 7541 Appendix B Huffman codes for ASCII '0'..'9'
    const DIGIT_CODES: [(u8, u32, u8); 10] = [
        (b'0', 0x00, 5),
        (b'1', 0x01, 5),
        (b'2', 0x02, 5),
        (b'3', 0x19, 6),
        (b'4', 0x1a, 6),
        (b'5', 0x1b, 6),
        (b'6', 0x1c, 6),
        (b'7', 0x1d, 6),
        (b'8', 0x1e, 6),
        (b'9', 0x1f, 6),
    ];
    let mut acc = 0u32;
    let mut bits = 0u8;
    let mut out = String::new();
    for &byte in src {
        for shift in (0..8).rev() {
            acc = (acc << 1) | u32::from((byte >> shift) & 1);
            bits += 1;
            if bits > 7 {
                return None;
            }
            if let Some(&(ch, _, _)) = DIGIT_CODES.iter().find(|&&(_, c, l)| l == bits && c == acc)
            {
                out.push(ch as char);
                acc = 0;
                bits = 0;
            } else if bits == 7 && acc != 0x7f {
                return None;
            }
        }
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if acc != mask {
            return None;
        }
    }
    Some(out)
}

fn qpack_read_str_raw<'a>(
    data: &'a [u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> Option<(bool, &'a [u8])> {
    if *pos >= data.len() {
        return None;
    }
    let huffman = (data[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_read_int(data, pos, prefix_bits)?;
    let end = (*pos).checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    Some((huffman, slice))
}

fn parse_qpack_status_value(huffman: bool, raw: &[u8]) -> Option<u16> {
    if huffman {
        qpack_decode_huffman_digits(raw)?.parse::<u16>().ok()
    } else {
        std::str::from_utf8(raw).ok()?.trim().parse::<u16>().ok()
    }
}

/// Encodes an RFC 8484 POST request as HTTP/3 `HEADERS` + `DATA` frames (RFC 9114 + RFC 9204).
pub(crate) fn encode_doh3_request(host_header: &str, path: &str, query: &[u8]) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(96 + host_header.len() + path.len());
    // QPACK Header Section Prefix: Required Insert Count = 0, Delta Base = 0
    hdr.push(0x00);
    hdr.push(0x00);
    // :method = POST (static table index 20 -> 0xC0 | 20 = 0xD4)
    hdr.push(0xD4);
    // :scheme = https (static table index 23 -> 0xC0 | 23 = 0xD7)
    hdr.push(0xD7);
    // :authority (static name ref index 0 -> 0x50)
    hdr.push(0x50);
    qpack_push_str_plain(&mut hdr, host_header);
    // :path (static name ref index 1 -> 0x51)
    hdr.push(0x51);
    qpack_push_str_plain(&mut hdr, path);
    qpack_push_literal(&mut hdr, "content-type", "application/dns-message");
    qpack_push_literal(&mut hdr, "accept", "application/dns-message");
    let cl = query.len().to_string();
    qpack_push_literal(&mut hdr, "content-length", &cl);

    let mut out = Vec::with_capacity(hdr.len() + query.len() + 16);
    // H3 HEADERS frame (type 0x01)
    h3_push_varint(&mut out, 0x01);
    h3_push_varint(&mut out, hdr.len() as u64);
    out.extend_from_slice(&hdr);
    // H3 DATA frame (type 0x00)
    h3_push_varint(&mut out, 0x00);
    h3_push_varint(&mut out, query.len() as u64);
    out.extend_from_slice(query);
    out
}

fn parse_doh3_headers_status(sec: &[u8]) -> Result<u16> {
    let mut pos = 0usize;
    let ric = qpack_read_int(sec, &mut pos, 8)
        .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK required insert count"))?;
    if ric != 0 {
        bail!("DoH3 unsupported QPACK dynamic table reference (ric={ric})");
    }
    let _db = qpack_read_int(sec, &mut pos, 7)
        .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK delta base"))?;

    let mut status: Option<u16> = None;
    while pos < sec.len() {
        let b = sec[pos];
        if (b & 0x80) != 0 {
            if (b & 0x40) == 0 {
                bail!("DoH3 unexpected QPACK dynamic indexed field with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 6)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK indexed int"))?;
            let code = match idx {
                24 => Some(103),
                25 => Some(200),
                26 => Some(304),
                27 => Some(404),
                28 => Some(503),
                63 => Some(100),
                64 => Some(204),
                65 => Some(206),
                66 => Some(302),
                67 => Some(400),
                68 => Some(403),
                69 => Some(421),
                70 => Some(425),
                71 => Some(500),
                _ => None,
            };
            if let Some(c) = code {
                status = Some(c);
            }
        } else if (b & 0x40) != 0 {
            if (b & 0x10) == 0 {
                bail!("DoH3 unexpected QPACK dynamic name-ref with ric=0");
            }
            let idx = qpack_read_int(sec, &mut pos, 4)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK name-ref int"))?;
            let (huff, raw) = qpack_read_str_raw(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK name-ref val"))?;
            if matches!(idx, 24..=28 | 63..=71)
                && let Some(c) = parse_qpack_status_value(huff, raw)
            {
                status = Some(c);
            }
        } else if (b & 0x20) != 0 {
            let (name_huff, name_raw) = qpack_read_str_raw(sec, &mut pos, 3)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK literal name"))?;
            let (val_huff, val_raw) = qpack_read_str_raw(sec, &mut pos, 7)
                .ok_or_else(|| anyhow::anyhow!("DoH3 bad QPACK literal val"))?;
            if !name_huff
                && name_raw.eq_ignore_ascii_case(b":status")
                && let Some(c) = parse_qpack_status_value(val_huff, val_raw)
            {
                status = Some(c);
            }
        } else {
            bail!("DoH3 unsupported QPACK field prefix {b:#04x}");
        }
    }
    status.ok_or_else(|| anyhow::anyhow!("DoH3 response missing :status"))
}

/// Parses an HTTP/3 response stream (`HEADERS` + `DATA` frames) and returns the DNS message body.
pub(crate) fn parse_doh3_response(raw: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut final_status: Option<u16> = None;
    let mut body = Vec::new();

    while pos < raw.len() {
        let (ftype, n1) = h3_read_varint(&raw[pos..])
            .ok_or_else(|| anyhow::anyhow!("DoH3 truncated frame type"))?;
        pos += n1;
        let (flen, n2) = h3_read_varint(&raw[pos..])
            .ok_or_else(|| anyhow::anyhow!("DoH3 truncated frame length"))?;
        pos += n2;
        let flen_usize =
            usize::try_from(flen).map_err(|_| anyhow::anyhow!("DoH3 frame length overflow"))?;
        let end = pos
            .checked_add(flen_usize)
            .ok_or_else(|| anyhow::anyhow!("DoH3 frame offset overflow"))?;
        if end > raw.len() {
            bail!("DoH3 truncated frame payload");
        }
        let payload = &raw[pos..end];
        pos = end;

        match ftype {
            0x01 => {
                // HEADERS: skip 1xx informational responses and ignore trailing headers after final status
                if final_status.is_none() {
                    let code = parse_doh3_headers_status(payload)?;
                    if !(100..200).contains(&code) {
                        final_status = Some(code);
                    }
                }
            }
            0x00 => {
                // DATA
                if body.len().saturating_add(payload.len()) > MAX_DOH_BODY_BYTES {
                    bail!("DoH3 response body exceeds {MAX_DOH_BODY_BYTES} bytes");
                }
                body.extend_from_slice(payload);
            }
            _ => {
                // Unknown / GREASE H3 frame types are ignored per RFC 9114 §9
            }
        }
    }

    let status = final_status.ok_or_else(|| anyhow::anyhow!("DoH3 response missing HEADERS"))?;
    if status != 200 {
        bail!("DoH3 server returned HTTP {status}");
    }
    if body.is_empty() {
        bail!("DoH3 empty response body");
    }
    Ok(body)
}

async fn forward_udp_dns(
    query: &[u8],
    target: &TargetAddr,
    detour: Option<&str>,
    outbounds: Option<&dyn OutboundLookup>,
    default_mark: Option<u32>,
    listen_addr: Option<SocketAddr>,
    tcp_fallback_on_tc: bool,
) -> Result<Vec<u8>> {
    if let Some(detour_tag) = detour {
        let deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
        let lookup = outbounds.ok_or_else(|| {
            anyhow::anyhow!("DNS detour '{detour_tag}' configured without outbound registry")
        })?;
        let ob = lookup
            .get_outbound(detour_tag)
            .ok_or_else(|| anyhow::anyhow!("DNS detour outbound '{detour_tag}' not found"))?;
        if ob.supports_udp() {
            let pkt = tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, ob.dial_udp(target))
                .await
                .with_context(|| format!("DNS detour '{detour_tag}' UDP dial timeout"))??;
            let rem = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or(Duration::from_millis(250));
            let resp = tokio::time::timeout(rem, async {
                pkt.send_to(query, target).await?;
                let mut resp = vec![0u8; 4096];
                loop {
                    let (n, from_addr) = pkt.recv_from(&mut resp).await?;
                    if !dns_sender_matches(target, &from_addr) {
                        continue;
                    }
                    if is_valid_dns_reply(query, &resp[..n]) {
                        resp.truncate(n);
                        return Ok::<Vec<u8>, anyhow::Error>(resp);
                    }
                }
            })
            .await
            .context("DNS detour UDP response timeout")??;
            if tcp_fallback_on_tc
                && resp.len() >= 12
                && (resp[2] & 0x02) != 0
                && let Some(tcp_rem) = deadline.checked_duration_since(tokio::time::Instant::now())
                && let Ok(Ok(stream)) = tokio::time::timeout(tcp_rem, ob.dial_tcp(target)).await
                && let Ok(Ok(tcp_resp)) =
                    tokio::time::timeout_at(deadline, forward_tcp_dns(stream, query)).await
            {
                return Ok(tcp_resp);
            }
            return Ok(resp);
        }
        // Fallback to TCP DNS when the detour outbound only supports TCP (e.g. HTTP proxy)
        let stream = tokio::time::timeout(DNS_UPSTREAM_TIMEOUT, ob.dial_tcp(target))
            .await
            .with_context(|| format!("DNS detour '{detour_tag}' TCP fallback dial timeout"))??;
        return forward_tcp_dns(stream, query).await;
    }

    let addrs = resolve_dns_target(target, default_mark, listen_addr).await?;
    let deadline = tokio::time::Instant::now() + DNS_UPSTREAM_TIMEOUT;
    let mut last_err = None;
    for (i, sa) in addrs.iter().copied().enumerate() {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        let remaining_cnt = (addrs.len() - i) as u32;
        let per_attempt = (rem / remaining_cnt)
            .max(Duration::from_millis(300))
            .min(rem);
        match forward_raw_udp_dns_timeout(query, sa, default_mark, per_attempt).await {
            Ok(resp) => {
                if tcp_fallback_on_tc
                    && resp.len() >= 12
                    && (resp[2] & 0x02) != 0
                    && let Some(tcp_rem) =
                        deadline.checked_duration_since(tokio::time::Instant::now())
                    && let Ok(tcp_resp) =
                        forward_raw_tcp_dns_timeout(query, sa, default_mark, tcp_rem).await
                {
                    return Ok(tcp_resp);
                }
                return Ok(resp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("UDP DNS forward failed for {target}")))
}

async fn forward_raw_udp_dns_timeout(
    query: &[u8],
    upstream: SocketAddr,
    default_mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let domain = if upstream.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let s2 = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    s2.set_nonblocking(true)?;
    if !is_loopback_ip(upstream.ip()) {
        apply_mark(&s2, default_mark)?;
    }
    let bind_addr: SocketAddr = if upstream.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    s2.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = s2.into();
    let sock = UdpSocket::from_std(std_udp)?;
    // Connect socket to upstream so kernel rejects spoofed off-path packets from other IPs/ports.
    sock.connect(upstream).await?;
    sock.send(query).await?;
    let mut resp = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    for _ in 0..8 {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            bail!("DNS upstream UDP timeout");
        };
        let n = tokio::time::timeout(rem, sock.recv(&mut resp)).await??;
        if is_valid_dns_reply(query, &resp[..n]) {
            resp.truncate(n);
            return Ok(resp);
        }
    }
    bail!("DNS upstream UDP returned only invalid or mismatched replies")
}

async fn forward_raw_tcp_dns_timeout(
    query: &[u8],
    upstream: SocketAddr,
    default_mark: Option<u32>,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        bail!("DNS query exceeds u16::MAX");
    }
    let domain = if upstream.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    if !is_loopback_ip(upstream.ip()) {
        apply_mark(&sock, default_mark)?;
    }
    let _ = sock.set_nodelay(true);
    let std_sock: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_sock);
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    tokio::time::timeout(timeout, async {
        let mut stream = tokio_sock.connect(upstream).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&frame).await?;
        stream.flush().await?;
        let mut len_b = [0u8; 2];
        stream.read_exact(&mut len_b).await?;
        let resp_len = u16::from_be_bytes(len_b) as usize;
        if resp_len < 12 {
            bail!("short TCP DNS response ({resp_len} bytes)");
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        if !is_valid_dns_reply(query, &resp) {
            bail!("TCP DNS invalid response or question mismatch");
        }
        Ok(resp)
    })
    .await
    .context("raw TCP DNS timeout")?
}

/// Parses QNAME, QTYPE, QCLASS, and end offset of a single-question standard DNS query
/// (QR=0, OPCODE=0, QDCOUNT=1, RFC 1035 wire QNAME <= 255 bytes, no embedded dots/CTLs in labels).
fn parse_dns_question_any_class(pkt: &[u8]) -> Option<(String, u16, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    // Require standard query: QR (bit 7) == 0 and OPCODE (bits 6..3) == 0
    if (pkt[2] & 0xF8) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut wire_len = 1usize; // terminating root 0-byte
    let mut labels = Vec::new();
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > pkt.len() {
            return None;
        }
        wire_len = wire_len.checked_add(1 + len)?;
        if wire_len > 255 {
            return None;
        }
        let raw_label = &pkt[pos..pos + len];
        // Reject literal dots (prevents `\x0agoogle.com\x00` cache/rule collision) and CTL/spaces.
        if raw_label
            .iter()
            .any(|&b| b == b'.' || b <= 0x20 || b == 0x7f)
        {
            return None;
        }
        labels.push(std::str::from_utf8(raw_label).ok()?.to_ascii_lowercase());
        pos += len;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    let qend = pos + 4;
    Some((labels.join("."), qtype, qclass, qend))
}

/// Parses QNAME, QTYPE, and end offset of a single-question standard DNS IN query
/// (QR=0, OPCODE=0, QDCOUNT=1, QCLASS=IN, RFC 1035 wire QNAME <= 255 bytes).
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    let (qname, qtype, qclass, qend) = parse_dns_question_any_class(pkt)?;
    if qclass != QCLASS_IN {
        return None;
    }
    Some((qname, qtype, qend))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= pkt.len() || steps > 128 {
            return None;
        }
        steps += 1;
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let len = b as usize;
        pos = pos.checked_add(1 + len)?;
    }
}

/// Extracts the minimum RR TTL across Answer and Authority sections of a DNS wire response.
fn extract_dns_min_ttl(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4;
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount.saturating_add(nscount) {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        pos += rdlen;
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
    }
    min_ttl
}

/// Decrements wire RR TTLs in Answer/Authority sections of a cached DNS reply by `elapsed_secs`
/// so downstream stub resolvers do not over-cache entries past their original expiry.
fn decrement_dns_ttls(pkt: &mut [u8], elapsed_secs: u32) {
    if elapsed_secs == 0 || pkt.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        if next + 4 > pkt.len() {
            return;
        }
        pos = next + 4;
    }
    for _ in 0..ancount.saturating_add(nscount) {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            return;
        }
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let remaining = ttl.saturating_sub(elapsed_secs).max(1);
        pkt[pos + 4..pos + 8].copy_from_slice(&remaining.to_be_bytes());
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return;
        }
        pos += rdlen;
    }
}

/// Rewrites wire RR TTLs in Answer/Authority sections of a DNS reply to `new_ttl`.
fn rewrite_dns_ttls(pkt: &mut [u8], new_ttl: u32) {
    if pkt.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        if next + 4 > pkt.len() {
            return;
        }
        pos = next + 4;
    }
    let ttl_bytes = new_ttl.to_be_bytes();
    for _ in 0..ancount.saturating_add(nscount) {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            return;
        }
        pkt[pos + 4..pos + 8].copy_from_slice(&ttl_bytes);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return;
        }
        pos += rdlen;
    }
}

/// Builds a standard RFC 1035 recursion-desired DNS query packet for `host` and `qtype`.
/// For `HTTPS` (Type 65) queries, appends an RFC 6891 EDNS0 OPT record advertising a 1232-byte
/// UDP payload size so multi-RR ECH responses do not truncate at the legacy 512-byte UDP limit.
pub(crate) fn build_dns_query_packet(txid: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        bail!("invalid DNS query hostname '{host}'");
    }
    let with_edns0 = qtype == 65;
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6 + if with_edns0 { 11 } else { 0 });
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 4]); // ANCOUNT=0, NSCOUNT=0
    pkt.extend_from_slice(&(if with_edns0 { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label in '{host}'");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    if with_edns0 {
        // RFC 6891 OPT pseudo-RR: root name (0), TYPE=OPT (41), CLASS=UDP payload 1232, TTL=0, RDLEN=0
        pkt.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    Ok(pkt)
}

/// Extracts deduplicated IPv4 (`QTYPE_A`) or IPv6 (`QTYPE_AAAA`) addresses from the Answer
/// section of a DNS wire response.
pub(crate) fn extract_dns_answer_ips(pkt: &[u8], expected_qtype: u16) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if pkt.len() < 12
        || (pkt[2] & 0x80) == 0
        || (pkt[2] & 0x02) != 0
        || (pkt[3] & 0x0F) != RCODE_NOERROR
    {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return ips;
        };
        if next + 4 > pkt.len() {
            return ips;
        }
        pos = next + 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN && rtype == expected_qtype {
            if rtype == QTYPE_A && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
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
    ips
}

/// Parses RFC 9460 `HTTPS` (Type 65) answer records from a wire DNS response and extracts
/// raw wire `ECHConfigList` values from `SvcParamKey = 5` (`ech`), ordered by `SvcPriority`.
pub fn extract_https_rr_ech_configs(pkt: &[u8]) -> Vec<Vec<u8>> {
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 {
        return Vec::new();
    }
    let rcode = pkt[3] & 0x0F;
    if rcode != RCODE_NOERROR {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return Vec::new();
        };
        if next + 4 > pkt.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut found: Vec<(u16, Vec<u8>)> = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = next + 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN && rtype == 65 && rdlen >= 3 {
            let rdata = &pkt[pos..pos + rdlen];
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            // RFC 9460 §2.4.2: priority == 0 is AliasMode and carries no SvcParams
            if priority > 0 {
                let mut rp = 2usize;
                // Skip uncompressed TargetName inside SVCB/HTTPS RDATA
                let mut valid_target = false;
                while rp < rdata.len() {
                    let label_len = rdata[rp] as usize;
                    rp += 1;
                    if label_len == 0 {
                        valid_target = true;
                        break;
                    }
                    if label_len >= 64 || rp + label_len > rdata.len() {
                        break;
                    }
                    rp += label_len;
                }
                if valid_target {
                    while rp + 4 <= rdata.len() {
                        let key = u16::from_be_bytes([rdata[rp], rdata[rp + 1]]);
                        let vlen = u16::from_be_bytes([rdata[rp + 2], rdata[rp + 3]]) as usize;
                        rp += 4;
                        if rp + vlen > rdata.len() {
                            break;
                        }
                        if key == 5 && vlen >= 4 {
                            // SvcParamKey 5 = ech (raw wire ECHConfigList)
                            found.push((priority, rdata[rp..rp + vlen].to_vec()));
                        }
                        rp += vlen;
                    }
                }
            }
        }
        pos += rdlen;
    }
    found.sort_by_key(|(prio, _)| *prio);
    found.into_iter().map(|(_, ech)| ech).collect()
}

/// Fetches a domain's RFC 9460 `HTTPS` (Type 65) `ech` SvcParam for standalone CLI probes
/// (`probe-tls --ech auto`), trying DoH upstreams (`dns.quad9.net`, `cloudflare-dns.com`,
/// `dns.google`) and falling back to `/etc/resolv.conf` UDP/53 if DoH endpoints are filtered.
pub async fn fetch_https_ech_via_cloudflare_doh(domain: &str) -> Result<Option<Vec<u8>>> {
    let txid = next_dns_txid();
    let query = build_dns_query_packet(txid, domain, 65)?;
    let doh_timeout = Duration::from_secs(3);
    let tls_cfg = build_tls_client_config(&["http/1.1".to_string()], false)?;
    let mut last_err: Option<anyhow::Error> = None;

    for (addr, host, path) in [
        ("9.9.9.9:443", "dns.quad9.net", "/dns-query"),
        ("1.1.1.1:443", "cloudflare-dns.com", "/dns-query"),
        ("8.8.8.8:443", "dns.google", "/dns-query"),
    ] {
        let attempt = async {
            let tcp = tokio::time::timeout(doh_timeout, tokio::net::TcpStream::connect(addr))
                .await
                .with_context(|| format!("DoH ECH connect timeout ({host})"))??;
            let connector = TlsConnector::from(Arc::clone(&tls_cfg));
            let sni = ServerName::try_from(host.to_string())
                .map_err(|_| anyhow::anyhow!("invalid DoH SNI '{host}'"))?;
            let tls = tokio::time::timeout(doh_timeout, connector.connect(sni, tcp))
                .await
                .with_context(|| format!("DoH ECH TLS timeout ({host})"))??;
            forward_doh_http1(tls, host, path, &query).await
        }
        .await;
        match attempt {
            Ok(reply) => {
                if (reply[2] & 0x02) != 0 {
                    last_err = Some(anyhow::anyhow!(
                        "DoH upstream ({host}) returned truncated (TC=1) DNS HTTPS response"
                    ));
                    continue;
                }
                let rcode = reply[3] & 0x0F;
                if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                    return Ok(extract_https_rr_ech_configs(&reply)
                        .into_iter()
                        .find(|wire| awgm_crypto::ech::select_ech_config(wire).is_ok()));
                }
                last_err = Some(anyhow::anyhow!(
                    "DoH upstream ({host}) returned DNS RCODE {rcode}"
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }

    // Fallback to local `/etc/resolv.conf` UDP/53 nameservers (works behind strict ISP DoH blocks)
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let target = SocketAddr::new(ip, 53);
                    if let Ok(mut reply) =
                        forward_raw_udp_dns_timeout(&query, target, None, doh_timeout).await
                    {
                        if (reply[2] & 0x02) != 0 {
                            match forward_raw_tcp_dns_timeout(&query, target, None, doh_timeout)
                                .await
                            {
                                Ok(tcp_reply) => reply = tcp_reply,
                                Err(e) => {
                                    last_err = Some(anyhow::anyhow!(
                                        "UDP DNS ({target}) returned TC=1 and TCP fallback failed: {e}"
                                    ));
                                    continue;
                                }
                            }
                        }
                        if (reply[2] & 0x02) != 0 {
                            last_err = Some(anyhow::anyhow!(
                                "DNS ({target}) returned truncated (TC=1) HTTPS response"
                            ));
                            continue;
                        }
                        let rcode = reply[3] & 0x0F;
                        if rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN {
                            return Ok(extract_https_rr_ech_configs(&reply)
                                .into_iter()
                                .find(|wire| awgm_crypto::ech::select_ech_config(wire).is_ok()));
                        }
                    }
                }
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("failed to fetch HTTPS ECH record for '{domain}'")))
}

fn build_header_only_rcode_response(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = vec![0u8; 12];
    out[0] = query[0];
    out[1] = query[1];
    // QR=1, preserve OPCODE and RD
    out[2] = 0x80 | (query[2] & 0x79);
    out[3] = 0x80 | (rcode & 0x0F);
    out
}

/// Truncates an oversized DNS reply to fit both the client's advertised UDP payload limit
/// (512 bytes without EDNS0, or `max(opt_udp_size, 512)`) and `max_transport_udp`, setting `TC=1`
/// and preserving a minimal EDNS0 OPT RR per RFC 6891 §6.1.1 / §7 when the client sent EDNS0.
pub fn truncate_dns_reply_for_udp_with_limit(
    query: &[u8],
    reply: &[u8],
    max_transport_udp: usize,
) -> Vec<u8> {
    let edns = inspect_query_edns0(query);
    let max_udp = usize::from(edns.udp_payload_size)
        .min(max_transport_udp)
        .min(65_507);
    if reply.len() <= max_udp || reply.len() < 12 {
        return reply.to_vec();
    }
    let qend = parse_dns_question_any_class(query)
        .map(|(_, _, _, end)| end)
        .filter(|&end| end <= max_udp && end <= query.len());
    let mut out = if let Some(end) = qend {
        let mut v = Vec::with_capacity(end + if edns.has_edns0 { 11 } else { 0 });
        v.extend_from_slice(&reply[..12]);
        v.extend_from_slice(&query[12..end]);
        v[4..6].copy_from_slice(&1u16.to_be_bytes());
        v
    } else {
        let mut v = reply[..12].to_vec();
        v[4..6].copy_from_slice(&0u16.to_be_bytes());
        v
    };
    out[2] |= 0x02; // TC=1
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    if edns.has_edns0 && out.len() + 11 <= max_udp {
        let ext_rcode = extract_reply_edns_ext_rcode(reply).unwrap_or(0);
        let do_byte = if edns.do_bit { 0x80 } else { 0x00 };
        out[10..12].copy_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, ext_rcode, 0x00, do_byte, 0x00, 0x00, 0x00,
        ]);
    } else {
        out[10..12].copy_from_slice(&0u16.to_be_bytes());
    }
    out
}

/// Truncates an oversized DNS reply to fit the client's advertised UDP payload limit
/// (512 bytes without EDNS0, or `max(opt_udp_size, 512)` clamped to 65507 bytes) with `TC=1`.
pub fn truncate_dns_reply_for_udp(query: &[u8], reply: &[u8]) -> Vec<u8> {
    truncate_dns_reply_for_udp_with_limit(query, reply, 65_507)
}

fn build_empty_rcode_response(query: &[u8], qend: usize, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&query[..qend]);
    out[2] = 0x80 | (query[2] & 0x01);
    out[3] = 0x80 | (rcode & 0x0F);
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    out
}

fn build_predefined_response(
    query: &[u8],
    qend: usize,
    qtype: u16,
    rcode: u8,
    answers: &[PredefinedRr],
) -> Vec<u8> {
    let matching: Vec<&PredefinedRr> = answers
        .iter()
        .filter(|rr| qtype == 255 || rr.qtype == qtype || rr.qtype == 5)
        .collect();
    if matching.is_empty() {
        return build_empty_rcode_response(query, qend, rcode);
    }
    let extra_bytes: usize = matching.iter().map(|rr| 12 + rr.rdata.len()).sum();
    let mut out = Vec::with_capacity(qend + extra_bytes);
    out.extend_from_slice(&query[..qend]);
    out[2] = 0x80 | (query[2] & 0x01);
    out[3] = 0x80 | (rcode & 0x0F);
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&(matching.len() as u16).to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    for rr in matching {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&rr.qtype.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rr.rdata);
    }
    out
}

fn build_fakeip_response(query: &[u8], qend: usize, qtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 16 + rdata.len());
    out.extend_from_slice(&query[..qend]);
    // Set QR=1, preserve RD bit, RA=1, RCODE=0
    out[2] = 0x80 | (query[2] & 0x01);
    out[3] = 0x80;
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&1u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());

    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&5u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::config::{
        DnsRuleConfig, DnsServerConfig, FakeIpConfig, QueryTypeOrVec, StringOrVec,
    };
    use awgm_proto::{BoxFuture, Outbound, OutboundRef, PacketStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![
            (txid >> 8) as u8,
            txid as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0x00);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&QCLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn synthesizes_fakeip_dns_answer_and_rejects_non_query() {
        let q = make_query(0x1234, "example.com", QTYPE_A);

        let (name, qtype, qend) = parse_dns_question(&q).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(qtype, QTYPE_A);
        assert_eq!(qend, q.len());

        // QR=1 response must not be treated as query
        let mut qr1 = q.clone();
        qr1[2] |= 0x80;
        assert!(parse_dns_question(&qr1).is_none());

        // Non-IN QCLASS must be rejected
        let mut ch = q.clone();
        let n = ch.len();
        ch[n - 1] = 3; // CHAOS
        assert!(parse_dns_question(&ch).is_none());

        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/18".to_string(),
        })
        .unwrap();
        let ip = pool.allocate_v4(&name);
        let mut resp = build_fakeip_response(&q, qend, QTYPE_A, &ip.octets());
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(&resp[resp.len() - 4..], &ip.octets());
        assert_eq!(extract_dns_min_ttl(&resp), Some(5));

        decrement_dns_ttls(&mut resp, 3);
        assert_eq!(extract_dns_min_ttl(&resp), Some(2));
        decrement_dns_ttls(&mut resp, 50);
        assert_eq!(extract_dns_min_ttl(&resp), Some(1));
    }

    #[tokio::test]
    async fn dns_rules_separate_local_from_fakeip_and_caches_with_txid_rewrite() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        let bg = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                if let Some((_, qtype, qend)) = parse_dns_question(pkt) {
                    let mut reply = build_fakeip_response(pkt, qend, qtype, &[93, 184, 216, 34]);
                    // Set TTL = 120s
                    let ttl_pos = reply.len() - 10;
                    reply[ttl_pos..ttl_pos + 4].copy_from_slice(&120u32.to_be_bytes());
                    let _ = udp_srv.send_to(&reply, peer).await;
                }
            }
        });

        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let dns_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "local".to_string(),
                    address: Some(format!("udp://{udp_addr}")),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "fakeip".to_string(),
                    address: Some("fakeip".to_string()),
                    ..Default::default()
                },
            ],
            rules: vec![
                DnsRuleConfig {
                    domain_suffix: StringOrVec(vec![".ru".to_string()]),
                    server: Some("local".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    domain: StringOrVec(vec!["ads.blocked".to_string()]),
                    action: Some("reject".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    query_type: QueryTypeOrVec(vec!["A".to_string(), "AAAA".to_string()]),
                    server: Some("fakeip".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("local".to_string()),
            ..Default::default()
        };

        let srv = DnsServer::from_config(&dns_cfg, Some(Arc::clone(&pool)), None).unwrap();

        // 1. `.ru` query routes to local UDP server, NOT FakeIP!
        let q1 = make_query(0x1111, "ya.ru", QTYPE_A);
        let r1 = srv.handle_query(&q1).await.unwrap();
        assert_eq!(&r1[0..2], &[0x11, 0x11]);
        assert_eq!(&r1[r1.len() - 4..], &[93, 184, 216, 34]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 2. Second query for `Ya.Ru` (mixed DNS 0x20 case) with different TXID hits cache
        // and preserves the query's Question section byte-for-byte
        let q2 = make_query(0x2222, "Ya.Ru", QTYPE_A);
        let (_, _, q2_end) = parse_dns_question(&q2).unwrap();
        let r2 = srv.handle_query(&q2).await.unwrap();
        assert_eq!(&r2[0..2], &[0x22, 0x22]);
        assert_eq!(&r2[12..q2_end], &q2[12..q2_end]);
        assert_eq!(&r2[r2.len() - 4..], &[93, 184, 216, 34]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 3. `ads.blocked` rejected with REFUSED (RCODE=5)
        let q3 = make_query(0x3333, "ads.blocked", QTYPE_A);
        let r3 = srv.handle_query(&q3).await.unwrap();
        assert_eq!(r3[3] & 0x0F, RCODE_REFUSED);

        // 4. `google.com` A query routes to FakeIP (198.18.x.x)
        let q4 = make_query(0x4444, "google.com", QTYPE_A);
        let r4 = srv.handle_query(&q4).await.unwrap();
        assert_eq!(r4[r4.len() - 4], 198);
        assert!(r4[r4.len() - 3] == 18 || r4[r4.len() - 3] == 19);

        bg.abort();
    }

    #[test]
    fn rejects_unknown_dns_server_type_and_unknown_query_type() {
        let bad_srv = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "q".to_string(),
                server_type: Some("bogus-proto".to_string()),
                server: Some("1.1.1.1".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_srv, None, None).is_err());

        // DoQ (`quic://` / type `quic`) and DoH3 (`h3://` / type `h3`) are accepted with valid endpoints
        let quic_and_h3 = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "doq".to_string(),
                    server_type: Some("quic".to_string()),
                    server: Some("dns.adguard-dns.com".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "doh3".to_string(),
                    address: Some("h3://1.1.1.1/dns-query".to_string()),
                    ..Default::default()
                },
            ],
            cache_capacity: Some(128),
            client_subnet: Some("1.2.3.4/24".to_string()),
            ..Default::default()
        };
        assert!(DnsServer::from_config(&quic_and_h3, None, None).is_ok());

        let bad_rule = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "u".to_string(),
                address: Some("udp://1.1.1.1:53".to_string()),
                ..Default::default()
            }],
            rules: vec![DnsRuleConfig {
                query_type: QueryTypeOrVec(vec!["BOGUS_TYPE".to_string()]),
                server: Some("u".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_rule, None, None).is_err());

        // Reject CRLF injection in DoH path
        let bad_doh = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "d".to_string(),
                server_type: Some("https".to_string()),
                server: Some("1.1.1.1".to_string()),
                path: Some("/dns-query\r\nX-Injected: 1".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&bad_doh, None, None).is_err());

        // Reject explicit fakeip server when FakeIP pool is not initialized (fail fast instead of NODATA)
        let typed_fakeip = DnsConfig {
            servers: vec![DnsServerConfig {
                tag: "fip".to_string(),
                server_type: Some("fakeip".to_string()),
                inet4_range: Some("198.18.0.0/16".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(DnsServer::from_config(&typed_fakeip, None, None).is_err());

        // sing-box 1.12 typed fakeip server without legacy dns.fakeip auto-derives valid FakeIpConfig
        let eff = typed_fakeip.effective_fakeip_config().unwrap();
        assert!(eff.enabled);
        assert_eq!(eff.inet4_range, "198.18.0.0/16");
        assert_eq!(eff.inet6_range, "fc00::/18");
        let pool = Arc::new(FakeIpPool::from_config(&eff).unwrap());
        assert!(DnsServer::from_config(&typed_fakeip, Some(pool), None).is_ok());

        // Explicit dns.fakeip.enabled = false overrides typed server and causes fail-fast
        let mut disabled_fakeip = typed_fakeip;
        disabled_fakeip.fakeip = Some(FakeIpConfig {
            enabled: false,
            ..FakeIpConfig::default()
        });
        assert!(disabled_fakeip.effective_fakeip_config().is_none());
    }

    #[tokio::test]
    async fn doh_http1_handles_chunked_keepalive_and_rejects_overflow() {
        assert!(try_decode_http_chunked(b"FFFFFFFF\r\n").is_err());
        assert!(try_decode_http_chunked(b"4\r\nABCDXX0\r\n\r\n").is_err());
        assert_eq!(
            try_decode_http_chunked(b"4\r\nABCD\r\n3\r\nEFG\r\n0\r\n\r\n").unwrap(),
            Some(b"ABCDEFG".to_vec())
        );

        // Keep-alive chunked DoH response must return immediately on `0\r\n\r\n` without waiting for EOF!
        let (mut srv, cli) = tokio::io::duplex(4096);
        let q = make_query(0x7788, "example.com", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let expected_reply = build_fakeip_response(&q, qend, QTYPE_A, &[1, 2, 3, 4]);
        let expected_clone = expected_reply.clone();

        let srv_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            let _ = srv.read(&mut req_buf).await.unwrap();
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n";
            srv.write_all(head.as_bytes()).await.unwrap();
            let chunk_hdr = format!("{:x}\r\n", expected_clone.len());
            srv.write_all(chunk_hdr.as_bytes()).await.unwrap();
            srv.write_all(&expected_clone).await.unwrap();
            srv.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            srv.flush().await.unwrap();
            // Intentionally keep `srv` open to simulate keep-alive server
            tokio::time::sleep(Duration::from_millis(500)).await;
        });

        let got = forward_doh_http1(cli, "1.1.1.1", "/dns-query", &q)
            .await
            .unwrap();
        assert_eq!(got, expected_reply);
        srv_task.abort();
    }

    #[tokio::test]
    async fn detour_udp_dns_drops_spoofed_sender_and_falls_back_to_tcp() {
        struct MockUdpPkt {
            replies: Mutex<Vec<(Vec<u8>, TargetAddr)>>,
        }
        impl PacketStream for MockUdpPkt {
            fn send_to<'a>(
                &'a self,
                data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                let n = data.len();
                Box::pin(async move { Ok(n) })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (pkt, from) = self.replies.lock().unwrap().remove(0);
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok((n, from))
                })
            }
        }
        struct MockDetourOb {
            udp: bool,
            replies: Vec<(Vec<u8>, TargetAddr)>,
        }
        impl Outbound for MockDetourOb {
            fn tag(&self) -> &str {
                "det"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn supports_udp(&self) -> bool {
                self.udp
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                let expected_ip = [4, 3, 2, 1];
                Box::pin(async move {
                    let (mut srv, cli) = tokio::io::duplex(2048);
                    tokio::spawn(async move {
                        let mut lb = [0u8; 2];
                        srv.read_exact(&mut lb).await.unwrap();
                        let len = u16::from_be_bytes(lb) as usize;
                        let mut q = vec![0u8; len];
                        srv.read_exact(&mut q).await.unwrap();
                        let (_, qtype, qend) = parse_dns_question(&q).unwrap();
                        let rep = build_fakeip_response(&q, qend, qtype, &expected_ip);
                        srv.write_all(&(rep.len() as u16).to_be_bytes())
                            .await
                            .unwrap();
                        srv.write_all(&rep).await.unwrap();
                        srv.flush().await.unwrap();
                    });
                    Ok(Box::new(cli) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                let replies = self.replies.clone();
                Box::pin(async move {
                    Ok(Box::new(MockUdpPkt {
                        replies: Mutex::new(replies),
                    }) as Box<dyn PacketStream>)
                })
            }
        }
        struct SingleLookup(OutboundRef);
        impl OutboundLookup for SingleLookup {
            fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
                (tag == "det").then(|| Arc::clone(&self.0))
            }
        }

        let q = make_query(0x99AA, "safe.test", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();
        let spoofed = build_fakeip_response(&q, qend, QTYPE_A, &[6, 6, 6, 6]);
        let real = build_fakeip_response(&q, qend, QTYPE_A, &[8, 8, 4, 4]);
        let target = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());

        let ob = Arc::new(MockDetourOb {
            udp: true,
            replies: vec![
                (spoofed, TargetAddr::Ip("1.2.3.4:53".parse().unwrap())),
                (real.clone(), target.clone()),
            ],
        });
        let lookup = SingleLookup(ob);
        let got = forward_udp_dns(&q, &target, Some("det"), Some(&lookup), None, None, true)
            .await
            .unwrap();
        assert_eq!(got, real);

        // When detour does not support UDP, falls back to TCP DNS
        let tcp_only = SingleLookup(Arc::new(MockDetourOb {
            udp: false,
            replies: vec![],
        }));
        let got_tcp = forward_udp_dns(&q, &target, Some("det"), Some(&tcp_only), None, None, true)
            .await
            .unwrap();
        assert_eq!(&got_tcp[got_tcp.len() - 4..], &[4, 3, 2, 1]);
    }

    #[tokio::test]
    async fn domain_resolver_prefers_ipv4_survives_blackholed_aaaa_and_honors_server_tag() {
        // Server 1 ("fast-v4"): answers A immediately with 203.0.113.10, silently blackholes AAAA
        let udp1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr1 = udp1.local_addr().unwrap();
        let bg1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = udp1.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply = build_fakeip_response(&buf[..n], qend, QTYPE_A, &[203, 0, 113, 10]);
                    let _ = udp1.send_to(&reply, peer).await;
                }
                // Intentionally drop AAAA packets to simulate Keenetic blackholed IPv6 DNS!
            }
        });

        // Server 2 ("alt"): answers A with 198.51.100.77
        let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = udp2.local_addr().unwrap();
        let bg2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = udp2.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply =
                        build_fakeip_response(&buf[..n], qend, QTYPE_A, &[198, 51, 100, 77]);
                    let _ = udp2.send_to(&reply, peer).await;
                }
            }
        });

        let dns_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "fast-v4".to_string(),
                    address: Some(format!("udp://{addr1}")),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "alt".to_string(),
                    address: Some(format!("udp://{addr2}")),
                    ..Default::default()
                },
            ],
            final_server: Some("fast-v4".to_string()),
            strategy: Some("prefer_ipv4".to_string()),
            ..Default::default()
        };
        let srv = DnsServer::from_config(&dns_cfg, None, None).unwrap();

        // 1. Default `prefer_ipv4` must return IPv4 promptly (~150ms grace) even when AAAA is blackholed
        let t0 = Instant::now();
        let ips = srv.resolve_host("speed.test", None, None).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "prefer_ipv4 stalled waiting for blackholed AAAA: {:?}",
            t0.elapsed()
        );

        // 2. Explicit `server_tag = Some("alt")` with `ipv4_only` routes to server 2 immediately
        let ips_alt = srv
            .resolve_host("speed.test", Some("alt"), Some("ipv4_only"))
            .await
            .unwrap();
        assert_eq!(ips_alt, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        // 3. `prefer_ipv6` with blackholed AAAA must STILL return IPv4 promptly via symmetric grace
        let t1 = Instant::now();
        let ips_v6pref = srv
            .resolve_host("speed2.test", Some("fast-v4"), Some("prefer_ipv6"))
            .await
            .unwrap();
        assert_eq!(ips_v6pref, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]);
        assert!(
            t1.elapsed() < Duration::from_secs(1),
            "prefer_ipv6 stalled waiting for blackholed AAAA: {:?}",
            t1.elapsed()
        );

        // 4. Unknown explicit server_tag fails closed (no silent leak to default)
        assert!(
            srv.resolve_host("speed.test", Some("missing"), None)
                .await
                .is_err()
        );

        // 5. Detoured `dns.final` is skipped on implicit bootstrap resolution (no recursion)
        let detoured_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "remote".to_string(),
                    address: Some("udp://1.1.1.1:53".to_string()),
                    detour: Some("proxy".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "bootstrap".to_string(),
                    address: Some(format!("udp://{addr2}")),
                    ..Default::default()
                },
            ],
            final_server: Some("remote".to_string()),
            strategy: Some("ipv4_only".to_string()),
            ..Default::default()
        };
        let srv_det = DnsServer::from_config(&detoured_cfg, None, None).unwrap();
        let boot_ips = srv_det
            .resolve_host("proxy.example", None, None)
            .await
            .unwrap();
        assert_eq!(boot_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        bg1.abort();
        bg2.abort();
    }

    #[tokio::test]
    async fn non_cyclic_detoured_dns_chain_succeeds_and_mutual_cycle_fails_closed() {
        use awgm_proto::{Outbound, OutboundRef, PacketStream};
        use std::sync::OnceLock;

        // Upstream UDP responder for `dns-local` (returns 198.51.100.42)
        let local_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_udp.local_addr().unwrap();
        let bg_local = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, peer) = local_udp.recv_from(&mut buf).await.unwrap();
                if let Some((_, qtype, qend)) = parse_dns_question(&buf[..n])
                    && qtype == QTYPE_A
                {
                    let reply =
                        build_fakeip_response(&buf[..n], qend, QTYPE_A, &[198, 51, 100, 42]);
                    let _ = local_udp.send_to(&reply, peer).await;
                }
            }
        });

        struct DirectMockPacket(UdpSocket);
        impl PacketStream for DirectMockPacket {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async move {
                    let TargetAddr::Ip(sa) = target else {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "expected ip",
                        ));
                    };
                    self.0.send_to(buf, sa).await
                })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (n, sa) = self.0.recv_from(buf).await?;
                    Ok((n, TargetAddr::Ip(sa)))
                })
            }
        }

        struct DirectOb;
        impl Outbound for DirectOb {
            fn tag(&self) -> &str {
                "direct"
            }
            fn kind(&self) -> &'static str {
                "Direct"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move { bail!("tcp unused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move {
                    let s = UdpSocket::bind("127.0.0.1:0").await?;
                    Ok(Box::new(DirectMockPacket(s)) as Box<dyn PacketStream>)
                })
            }
        }

        struct FixedReplyPkt([u8; 4], Mutex<Option<(Vec<u8>, TargetAddr)>>);
        impl PacketStream for FixedReplyPkt {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, std::io::Result<usize>> {
                Box::pin(async move {
                    if let Some((_, qtype, qend)) = parse_dns_question(buf) {
                        let rep = build_fakeip_response(buf, qend, qtype, &self.0);
                        *self.1.lock().unwrap() = Some((rep, target.clone()));
                    }
                    Ok(buf.len())
                })
            }
            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, std::io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let (rep, from) = self.1.lock().unwrap().take().unwrap();
                    buf[..rep.len()].copy_from_slice(&rep);
                    Ok((rep.len(), from))
                })
            }
        }

        struct ResolvingProxyOb {
            tag: String,
            resolver_tag: String,
            dns_slot: Arc<OnceLock<Arc<DnsServer>>>,
            answer_ip: [u8; 4],
        }
        impl Outbound for ResolvingProxyOb {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &'static str {
                "MockProxy"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move { bail!("tcp unused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                let dns_slot = Arc::clone(&self.dns_slot);
                let resolver_tag = self.resolver_tag.clone();
                let answer_ip = self.answer_ip;
                Box::pin(async move {
                    let dns = dns_slot.get().unwrap();
                    let ips = dns
                        .resolve_host("proxy.example", Some(&resolver_tag), Some("ipv4_only"))
                        .await?;
                    assert!(!ips.is_empty());
                    Ok(Box::new(FixedReplyPkt(answer_ip, Mutex::new(None)))
                        as Box<dyn PacketStream>)
                })
            }
        }

        struct MapLookup(HashMap<String, OutboundRef>);
        impl OutboundLookup for MapLookup {
            fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
                self.0.get(tag).cloned()
            }
        }

        // 1. Non-cyclic chain during client query (`depth = 1 -> 2`):
        // client -> `dns-remote` (detour: `proxy`) -> `proxy` resolves via `dns-local` (detour: `direct`)
        let dns_slot = Arc::new(OnceLock::new());
        let mut obs: HashMap<String, OutboundRef> = HashMap::new();
        obs.insert("direct".to_string(), Arc::new(DirectOb));
        obs.insert(
            "proxy".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "proxy".to_string(),
                resolver_tag: "dns-local".to_string(),
                dns_slot: Arc::clone(&dns_slot),
                answer_ip: [203, 0, 113, 99],
            }),
        );
        let lookup: Arc<dyn OutboundLookup> = Arc::new(MapLookup(obs));
        let cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "dns-remote".to_string(),
                    address: Some("udp://8.8.8.8:53".to_string()),
                    detour: Some("proxy".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "dns-local".to_string(),
                    address: Some(format!("udp://{local_addr}")),
                    detour: Some("direct".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("dns-remote".to_string()),
            ..Default::default()
        };
        let srv = Arc::new(
            DnsServer::from_config_with_deps(
                &cfg,
                None,
                None,
                Arc::new(RwLock::new(HashMap::new())),
                Some(Arc::downgrade(&lookup)),
            )
            .unwrap(),
        );
        let _ = dns_slot.set(Arc::clone(&srv));

        let q = make_query(0x4242, "app.test", QTYPE_A);
        let reply = srv
            .handle_query(&q)
            .await
            .expect("non-cyclic detoured chain should succeed");
        assert_eq!(
            extract_dns_answer_ips(&reply, QTYPE_A),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]
        );

        // 2. Mutual cycle: `dns-a` (detour: `ob-a` -> `dns-b`) <-> `dns-b` (detour: `ob-b` -> `dns-a`) fails closed
        let cyc_slot = Arc::new(OnceLock::new());
        let mut cyc_obs: HashMap<String, OutboundRef> = HashMap::new();
        cyc_obs.insert(
            "ob-a".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "ob-a".to_string(),
                resolver_tag: "dns-b".to_string(),
                dns_slot: Arc::clone(&cyc_slot),
                answer_ip: [1, 1, 1, 1],
            }),
        );
        cyc_obs.insert(
            "ob-b".to_string(),
            Arc::new(ResolvingProxyOb {
                tag: "ob-b".to_string(),
                resolver_tag: "dns-a".to_string(),
                dns_slot: Arc::clone(&cyc_slot),
                answer_ip: [2, 2, 2, 2],
            }),
        );
        let cyc_lookup: Arc<dyn OutboundLookup> = Arc::new(MapLookup(cyc_obs));
        let cyc_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "dns-a".to_string(),
                    address: Some("udp://8.8.8.8:53".to_string()),
                    detour: Some("ob-a".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "dns-b".to_string(),
                    address: Some("udp://8.8.4.4:53".to_string()),
                    detour: Some("ob-b".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("dns-a".to_string()),
            ..Default::default()
        };
        let cyc_srv = Arc::new(
            DnsServer::from_config_with_deps(
                &cyc_cfg,
                None,
                None,
                Arc::new(RwLock::new(HashMap::new())),
                Some(Arc::downgrade(&cyc_lookup)),
            )
            .unwrap(),
        );
        let _ = cyc_slot.set(Arc::clone(&cyc_srv));
        let cyc_resp = cyc_srv
            .handle_query(&q)
            .await
            .expect("cyclic DNS resolver must reply SERVFAIL instead of silently dropping");
        assert_eq!(cyc_resp[3] & 0x0F, RCODE_SERVFAIL);

        // 3. Self-loop filter excludes listener loopback / unspecified port-53 aliases
        assert!(is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("127.0.0.1:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("0.0.0.0:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "[::1]:53".parse().unwrap(),
            Some("[::]:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "0.0.0.0:53".parse().unwrap(),
            Some("127.0.0.1:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "0.0.0.0:53".parse().unwrap(),
            Some("[::]:53".parse().unwrap())
        ));
        assert!(is_self_dns_resolver(
            "[::]:53".parse().unwrap(),
            Some("[::1]:53".parse().unwrap())
        ));
        assert!(!is_self_dns_resolver(
            "1.1.1.1:53".parse().unwrap(),
            Some("0.0.0.0:53".parse().unwrap())
        ));
        assert!(!is_self_dns_resolver(
            "127.0.0.1:53".parse().unwrap(),
            Some("127.0.0.1:15353".parse().unwrap())
        ));

        // 4. Conditional/inverted/reject `outbound: any` DNS rules must NOT capture `outbound_any_server_idx`,
        // and multi-byte UTF-8 server addresses must not panic on prefix slicing.
        let utf8_srv = DnsServerConfig {
            tag: "bad-utf8".to_string(),
            address: Some("aпривет".to_string()),
            ..Default::default()
        };
        assert!(!utf8_srv.is_rcode_server());
        assert!(parse_dns_server_config(&utf8_srv).is_err()); // rejects non-ASCII without panicking on UTF-8 boundary

        let scoped_cfg = DnsConfig {
            servers: vec![
                DnsServerConfig {
                    tag: "corp".to_string(),
                    address: Some("udp://10.0.0.53:53".to_string()),
                    ..Default::default()
                },
                DnsServerConfig {
                    tag: "fallback".to_string(),
                    address: Some(format!("udp://{local_addr}")),
                    ..Default::default()
                },
            ],
            rules: vec![
                DnsRuleConfig {
                    outbound: awgm_proto::config::StringOrVec(vec!["any".to_string()]),
                    domain_suffix: awgm_proto::config::StringOrVec(vec![".corp.lan".to_string()]),
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    outbound: awgm_proto::config::StringOrVec(vec!["any".to_string()]),
                    invert: true,
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
                DnsRuleConfig {
                    outbound: awgm_proto::config::StringOrVec(vec!["any".to_string()]),
                    action: Some("reject".to_string()),
                    server: Some("corp".to_string()),
                    ..Default::default()
                },
            ],
            final_server: Some("fallback".to_string()),
            ..Default::default()
        };
        let scoped_srv = DnsServer::from_config(&scoped_cfg, None, None).unwrap();
        assert_eq!(scoped_srv.outbound_any_server_idx, None);

        bg_local.abort();
    }

    #[test]
    fn extracts_ech_config_from_rfc9460_https_rr() {
        let q = make_query(0xabcd, "crypto.cloudflare.com", 65);
        let ech_a = vec![0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb];
        let ech_b = vec![0x00, 0x06, 0xfe, 0x0d, 0x00, 0x02, 0xcc, 0xdd];

        // Build DNS response with 3 HTTPS answers:
        // 1. priority=0 (AliasMode, must be skipped)
        // 2. priority=2 with alpn(key=1) + ech(key=5, ech_b)
        // 3. priority=1 with ech(key=5, ech_a) + ipv4hint(key=4)
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&3u16.to_be_bytes());

        let push_https_rr = |buf: &mut Vec<u8>, rdata: &[u8]| {
            buf.extend_from_slice(&[0xc0, 0x0c]);
            buf.extend_from_slice(&65u16.to_be_bytes());
            buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
            buf.extend_from_slice(&300u32.to_be_bytes());
            buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            buf.extend_from_slice(rdata);
        };

        // RR 1: AliasMode priority=0, target="alias.example."
        let rdata_alias = [0x00, 0x00, 0x05, b'a', b'l', b'i', b'a', b's', 0x00];
        push_https_rr(&mut resp, &rdata_alias);

        // RR 2: priority=2, target=".", alpn="h2", ech=ech_b
        let mut rdata_2 = vec![0x00, 0x02, 0x00];
        rdata_2.extend_from_slice(&1u16.to_be_bytes()); // key=1 alpn
        rdata_2.extend_from_slice(&3u16.to_be_bytes());
        rdata_2.extend_from_slice(&[0x02, b'h', b'2']);
        rdata_2.extend_from_slice(&5u16.to_be_bytes()); // key=5 ech
        rdata_2.extend_from_slice(&(ech_b.len() as u16).to_be_bytes());
        rdata_2.extend_from_slice(&ech_b);
        push_https_rr(&mut resp, &rdata_2);

        // RR 3: priority=1, target=".", ech=ech_a, ipv4hint=1.1.1.1
        let mut rdata_1 = vec![0x00, 0x01, 0x00];
        rdata_1.extend_from_slice(&5u16.to_be_bytes()); // key=5 ech
        rdata_1.extend_from_slice(&(ech_a.len() as u16).to_be_bytes());
        rdata_1.extend_from_slice(&ech_a);
        rdata_1.extend_from_slice(&4u16.to_be_bytes()); // key=4 ipv4hint
        rdata_1.extend_from_slice(&4u16.to_be_bytes());
        rdata_1.extend_from_slice(&[1, 1, 1, 1]);
        push_https_rr(&mut resp, &rdata_1);

        let extracted = extract_https_rr_ech_configs(&resp);
        assert_eq!(extracted.len(), 2);
        // Must be ordered by SvcPriority (priority 1 before priority 2)
        assert_eq!(extracted[0], ech_a);
        assert_eq!(extracted[1], ech_b);
    }

    #[test]
    fn edns0_client_subnet_injection_and_h3_doh3_framing() {
        // 1. RFC 7871 EDNS0 Client Subnet masks host bits and injects OPT Option 8
        let ecs_v4 = parse_edns_client_subnet("192.0.2.177/24").unwrap();
        assert_eq!(ecs_v4.family, 1);
        assert_eq!(ecs_v4.source_prefix, 24);
        assert_eq!(ecs_v4.addr, vec![192, 0, 2]);

        let ecs_v6 = parse_edns_client_subnet("2001:db8:abcd:1234::1/48").unwrap();
        assert_eq!(ecs_v6.family, 2);
        assert_eq!(ecs_v6.source_prefix, 48);
        assert_eq!(ecs_v6.addr, vec![0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd]);

        let base_q = make_query(0x4242, "geo.example.com", QTYPE_A);
        let with_ecs = inject_edns0_client_subnet(&base_q, &ecs_v4);
        // ARCOUNT incremented to 1, OPT type 41 appended with Option Code 8
        assert_eq!(u16::from_be_bytes([with_ecs[10], with_ecs[11]]), 1);
        assert!(with_ecs.windows(4).any(|w| w == [0x00, 0x08, 0x00, 0x07]));
        // Re-injecting into a query that already has Option 8 MUST be a no-op
        let idempotent = inject_edns0_client_subnet(&with_ecs, &ecs_v6);
        assert_eq!(idempotent, with_ecs);

        // Appending into a query that ALREADY has an OPT record (e.g. Type 65 EDNS0) updates RDLEN cleanly
        let q65 = build_dns_query_packet(0x5555, "cf.example.com", 65).unwrap();
        let q65_ecs = inject_edns0_client_subnet(&q65, &ecs_v4);
        assert_eq!(u16::from_be_bytes([q65_ecs[10], q65_ecs[11]]), 1);
        assert_eq!(q65_ecs.len(), q65.len() + 11);

        // 2. Verify DoH3 H3 request encoding & response parsing (QPACK static :status 200 + DATA)
        let h3_req = encode_doh3_request("cloudflare-dns.com", "/dns-query", &base_q);
        assert_eq!(h3_req[0], 0x01); // H3 HEADERS frame first
        // Build synthetic H3 response: HEADERS([0x00, 0x00, 0xd9]) + DATA(reply)
        let mut h3_resp = Vec::new();
        h3_push_varint(&mut h3_resp, 0x01); // HEADERS
        h3_push_varint(&mut h3_resp, 3);
        h3_resp.extend_from_slice(&[0x00, 0x00, 0xd9]); // RIC=0, DB=0, :status 200
        let (_, _, qend) = parse_dns_question(&base_q).unwrap();
        let dns_reply = build_fakeip_response(&base_q, qend, QTYPE_A, &[9, 9, 9, 9]);
        h3_push_varint(&mut h3_resp, 0x00); // DATA
        h3_push_varint(&mut h3_resp, dns_reply.len() as u64);
        h3_resp.extend_from_slice(&dns_reply);
        let parsed_body = parse_doh3_response(&h3_resp).unwrap();
        assert_eq!(parsed_body, dns_reply);

        // 3. Verify QPACK Huffman digit decoder handles 7-bit EOS padding (e.g., 429, 504)
        assert_eq!(
            qpack_decode_huffman_digits(&[0x68, 0x4f, 0xff]).as_deref(),
            Some("429")
        );
        assert_eq!(
            qpack_decode_huffman_digits(&[0x6c, 0x0d, 0x7f]).as_deref(),
            Some("504")
        );
        assert_eq!(qpack_decode_huffman_digits(&[0x68, 0x4f, 0xfe]), None);
    }

    #[test]
    fn dns_network_change_bumps_epoch_and_clears_cache_preserving_fakeip() {
        let fakeip = Arc::new(
            FakeIpPool::from_config(&awgm_proto::config::FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let mapped_ip = fakeip.allocate_v4("stay.example.com");
        let srv = DnsServer::default_for_hijack(Some(Arc::clone(&fakeip)), None);
        {
            let mut cache = srv.cache.as_ref().unwrap().lock().unwrap();
            cache.put(
                (
                    "default".to_string(),
                    "cached.example.com".to_string(),
                    QTYPE_A,
                    None,
                    false,
                    None,
                ),
                CachedDnsReply {
                    wire: vec![1, 2, 3, 4],
                    inserted_at: Instant::now(),
                    expires_at: Instant::now() + Duration::from_secs(60),
                },
            );
            assert_eq!(cache.len(), 1);
        }
        assert_eq!(srv.net_epoch.load(AtomicOrdering::Acquire), 0);

        srv.on_network_change();

        assert_eq!(srv.net_epoch.load(AtomicOrdering::Acquire), 1);
        assert_eq!(srv.cache.as_ref().unwrap().lock().unwrap().len(), 0);
        // FakeIP allocation MUST remain intact across WAN flaps so active TUN flows survive.
        assert_eq!(
            fakeip.lookup_domain(IpAddr::V4(mapped_ip)).as_deref(),
            Some("stay.example.com")
        );
    }

    #[tokio::test]
    async fn dns_rules_support_predefined_reject_drop_source_ip_regex_and_catchall_guard() {
        let cfg: DnsConfig = serde_json::from_str(
            r#"{
                "servers": [
                    {"tag": "rcode-nx", "address": "rcode://name_error"}
                ],
                "rules": [
                    {"source_mac_address": "aa:bb:cc:dd:ee:ff", "action": "reject"},
                    {
                        "domain": "router.keenetic.net",
                        "action": "predefined",
                        "rcode": "NOERROR",
                        "answer": ["router.keenetic.net. 120 IN A 192.168.90.1"]
                    },
                    {
                        "domain_suffix": "no-aaaa.test",
                        "query_type": ["AAAA"],
                        "action": "predefined",
                        "rcode": "NOERROR"
                    },
                    {
                        "domain_regex": "^drop-[0-9]+\\.test$",
                        "action": "reject",
                        "method": "drop"
                    },
                    {
                        "source_ip_cidr": "192.168.50.0/24",
                        "action": "reject",
                        "rcode": "REFUSED"
                    }
                ],
                "final": "rcode-nx"
            }"#,
        )
        .unwrap();
        let srv = DnsServer::from_config(&cfg, None, None).unwrap();

        // 1. Predefined A record returns 192.168.90.1 (and unsupported source_mac_address rule didn't catch it)
        let q_a = make_query(0x1001, "router.keenetic.net", QTYPE_A);
        let r_a = srv
            .handle_query_with_client(&q_a, Some("192.168.90.10".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(r_a[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([r_a[6], r_a[7]]), 1);
        assert_eq!(&r_a[r_a.len() - 4..], &[192, 168, 90, 1]);

        // 2. Predefined empty answer for AAAA returns NODATA (NOERROR, ANCOUNT=0)
        let q_aaaa = make_query(0x1002, "foo.no-aaaa.test", QTYPE_AAAA);
        let r_aaaa = srv.handle_query(&q_aaaa).await.unwrap();
        assert_eq!(r_aaaa[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 0);

        // 3. domain_regex + reject method="drop" returns None
        let q_drop = make_query(0x1003, "drop-42.test", QTYPE_A);
        assert!(srv.handle_query(&q_drop).await.is_none());

        // 4. source_ip_cidr matches 192.168.50.5 -> REFUSED, but 192.168.90.10 falls through to final (NXDOMAIN)
        let q_src = make_query(0x1004, "example.org", QTYPE_A);
        let r_refused = srv
            .handle_query_with_client(&q_src, Some("192.168.50.5".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(r_refused[3] & 0x0F, RCODE_REFUSED);
        let r_nx = srv
            .handle_query_with_client(&q_src, Some("192.168.90.10".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(r_nx[3] & 0x0F, RCODE_NXDOMAIN);
    }

    #[tokio::test]
    async fn dns_reply_validation_udp_retry_tc_rejection_and_nested_sem_bypass() {
        let q = make_query(0x4242, "Example.COM", QTYPE_A);
        let (_, _, qend) = parse_dns_question(&q).unwrap();

        // 1. Valid reply with different QNAME casing passes; mismatched QNAME/QTYPE/OPCODE rejected.
        let mut good = build_fakeip_response(&q, qend, QTYPE_A, &[1, 2, 3, 4]);
        assert!(is_valid_dns_reply(&q, &good));
        for b in &mut good[12..qend - 4] {
            *b = b.to_ascii_lowercase();
        }
        assert!(is_valid_dns_reply(&q, &good));

        // Mismatched QNAME with same TXID must be rejected.
        let q_other = make_query(0x4242, "evil.example", QTYPE_A);
        let (_, _, oend) = parse_dns_question(&q_other).unwrap();
        let bad_qname = build_fakeip_response(&q_other, oend, QTYPE_A, &[6, 6, 6, 6]);
        assert!(!is_valid_dns_reply(&q, &bad_qname));

        // Non-zero OPCODE with matching TXID must be rejected.
        let mut bad_opcode = good.clone();
        bad_opcode[2] |= 0x08;
        assert!(!is_valid_dns_reply(&q, &bad_opcode));

        // Compression pointer into header (< 12) or >255-byte compressed QNAME loop must be rejected.
        let mut ptr_hdr = good.clone();
        ptr_hdr[12] = 0xC0;
        ptr_hdr[13] = 0x00;
        assert!(!is_valid_dns_reply(&q, &ptr_hdr));

        // Literal dot inside a single label must NOT match separate labels (`a\.b.com` != `a.b.com`).
        let mut q_dot = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q_dot.extend_from_slice(&[3, b'a', b'.', b'b', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        let q_sep = make_query(0x4242, "a.b.com", QTYPE_A);
        let (_, _, s_end) = parse_dns_question(&q_sep).unwrap();
        let rep_sep = build_fakeip_response(&q_sep, s_end, QTYPE_A, &[1, 1, 1, 1]);
        assert!(!is_valid_dns_reply(&q_dot, &rep_sep));

        // TC=1 truncated reply must yield empty IPs from extract_dns_answer_ips.
        let mut trunc = good.clone();
        trunc[2] |= 0x02;
        assert!(extract_dns_answer_ips(&trunc, QTYPE_A).is_empty());
        assert_eq!(
            extract_dns_answer_ips(&good, QTYPE_A),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );

        // 2. forward_raw_udp_dns_timeout discards mismatched leading datagram and accepts valid 2nd.
        let mock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock.local_addr().unwrap();
        let bad_clone = bad_qname.clone();
        let good_clone = good.clone();
        let mock_task = tokio::spawn(async move {
            let mut b = [0u8; 512];
            let (_, peer) = mock.recv_from(&mut b).await.unwrap();
            let _ = mock.send_to(&bad_clone, peer).await;
            let _ = mock.send_to(&good_clone, peer).await;
        });
        let got = forward_raw_udp_dns_timeout(&q, mock_addr, None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(got, good);
        let _ = mock_task.await;

        // 3. Re-entrant nested domain_resolver does NOT self-starve even when forward_sem has 0 free permits.
        let dr_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dr_addr = dr_sock.local_addr().unwrap();
        let dr_task = tokio::spawn(async move {
            let mut b = [0u8; 512];
            if let Ok((n, peer)) = dr_sock.recv_from(&mut b).await
                && let Some((_, qt, qe)) = parse_dns_question(&b[..n])
            {
                let rep = if qt == QTYPE_A {
                    build_fakeip_response(&b[..n], qe, QTYPE_A, &[127, 0, 0, 1])
                } else {
                    build_empty_rcode_response(&b[..n], qe, RCODE_NOERROR)
                };
                let _ = dr_sock.send_to(&rep, peer).await;
            }
        });
        let cfg: DnsConfig = serde_json::from_str(&format!(
            r#"{{
                "servers": [
                    {{"tag": "dr", "type": "udp", "server": "127.0.0.1", "server_port": {}}}
                ],
                "final": "dr"
            }}"#,
            dr_addr.port()
        ))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, None, None).unwrap();
        let _held = srv
            .forward_sem
            .acquire_many(MAX_CONCURRENT_DNS_FORWARDS as u32)
            .await
            .unwrap();
        // Top-level DomainResolver::resolve_host (stack len == 1) MUST still respect forward_sem.
        assert!(
            srv.resolve_host("toplevel.test", Some("dr"), Some("ipv4_only"))
                .await
                .is_err(),
            "top-level DomainResolver call must respect forward_sem when exhausted"
        );
        // Nested resolution inside an outer query (stack len >= 2) bypasses forward_sem cleanly.
        let nested_res = DNS_RESOLVE_STACK
            .scope(
                Arc::new(vec!["outer".to_string()]),
                srv.resolve_host("upstream.test", Some("dr"), Some("ipv4_only")),
            )
            .await
            .unwrap();
        assert_eq!(nested_res, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        dr_task.abort();
    }

    #[tokio::test]
    async fn dns_hardening_header_validation_embedded_dots_cache_flags_rule_modifiers_tc_tcp_and_config()
     {
        // 1. Parse/header hardening: QDCOUNT != 1, embedded dot in label, >255B QNAME, QR=1, OPCODE!=0, QCLASS!=IN.
        let mut qd2 = make_query(0x1001, "a.test", QTYPE_A);
        qd2[5] = 2; // QDCOUNT=2
        assert!(parse_dns_question(&qd2).is_none());
        let mut q_dot = vec![0x10, 0x02, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q_dot.extend_from_slice(&[
            10, b'g', b'o', b'o', b'g', b'l', b'e', b'.', b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        assert!(parse_dns_question(&q_dot).is_none());

        // >255B wire QNAME (5 labels * 55 bytes = 280 wire bytes)
        let mut q_long = vec![0x10, 0x03, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            q_long.push(55);
            q_long.extend_from_slice(&[b'a'; 55]);
        }
        q_long.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse_dns_question(&q_long).is_none());

        // `is_valid_dns_reply` rejects QDCOUNT != 1
        let mut qd2_resp = qd2.clone();
        qd2_resp[2] |= 0x80;
        assert!(!is_valid_dns_reply(&qd2, &qd2_resp));

        // Mock upstream serving both UDP (returns TC=1 for `tc.example`, normal A for others)
        // and TCP on the same port (returns full non-truncated A for `tc.example`).
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_addr = udp_sock.local_addr().unwrap();
        let tcp_listener = tokio::net::TcpListener::bind(up_addr).await.unwrap();
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits_bg = Arc::clone(&udp_hits);
        let tcp_hits_bg = Arc::clone(&tcp_hits);

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                udp_hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                if let Some((qname, qtype, qend)) = parse_dns_question(pkt) {
                    let mut reply = build_fakeip_response(pkt, qend, qtype, &[198, 51, 100, 1]);
                    if qname == "tc.example" {
                        reply[2] |= 0x02; // TC=1 -> triggers TCP fallback
                    } else {
                        let ttl_pos = reply.len() - 10;
                        reply[ttl_pos..ttl_pos + 4].copy_from_slice(&300u32.to_be_bytes());
                    }
                    let _ = udp_sock.send_to(&reply, peer).await;
                }
            }
        });
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp_listener.accept().await {
                tcp_hits_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut len_b = [0u8; 2];
                    if stream.read_exact(&mut len_b).await.is_ok() {
                        let n = u16::from_be_bytes(len_b) as usize;
                        let mut q = vec![0u8; n];
                        if stream.read_exact(&mut q).await.is_ok()
                            && let Some((_, qtype, qend)) = parse_dns_question(&q)
                        {
                            let rep = build_fakeip_response(&q, qend, qtype, &[198, 51, 100, 77]);
                            let _ = stream.write_all(&(rep.len() as u16).to_be_bytes()).await;
                            let _ = stream.write_all(&rep).await;
                            let _ = stream.flush().await;
                        }
                    }
                });
            }
        });

        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let cfg: DnsConfig = serde_json::from_str(&format!(
            r#"{{
                "servers": [
                    {{"tag": "up", "type": "udp", "server": "127.0.0.1", "server_port": {}}},
                    {{"tag": "fip", "type": "fakeip"}}
                ],
                "rules": [
                    {{"domain": ["nocache.test"], "server": "up", "disable_cache": true}},
                    {{"domain": ["ttl.test"], "server": "up", "rewrite_ttl": 42}},
                    {{"domain": ["v4only.test"], "server": "up", "strategy": "ipv4_only"}},
                    {{"domain": ["fiproot.test"], "server": "fip"}}
                ],
                "final": "up"
            }}"#,
            up_addr.port()
        ))
        .unwrap();
        let srv = DnsServer::from_config(&cfg, Some(Arc::clone(&pool)), None).unwrap();

        // QR=1 dropped; OPCODE!=0 -> NOTIMP; QDCOUNT!=1 -> FORMERR; embedded dot -> FORMERR; QCLASS=CH -> REFUSED
        let mut qr1 = make_query(0x11, "ok.test", QTYPE_A);
        qr1[2] |= 0x80;
        assert!(srv.handle_query(&qr1).await.is_none());

        let mut op_update = make_query(0x12, "ok.test", QTYPE_A);
        op_update[2] |= 0x28; // OPCODE=5
        assert_eq!(
            srv.handle_query(&op_update).await.unwrap()[3] & 0x0F,
            RCODE_NOTIMP
        );

        assert_eq!(
            srv.handle_query(&qd2).await.unwrap()[3] & 0x0F,
            RCODE_FORMERR
        );
        assert_eq!(
            srv.handle_query(&q_dot).await.unwrap()[3] & 0x0F,
            RCODE_FORMERR
        );
        assert_eq!(
            srv.handle_query(&q_long).await.unwrap()[3] & 0x0F,
            RCODE_FORMERR
        );

        let mut ch_q = make_query(0x13, "version.bind", 16);
        let ch_len = ch_q.len();
        ch_q[ch_len - 1] = 3; // QCLASS=CH
        assert_eq!(
            srv.handle_query(&ch_q).await.unwrap()[3] & 0x0F,
            RCODE_REFUSED
        );
        assert_eq!(
            udp_hits.load(Ordering::Relaxed),
            0,
            "rejected/dropped queries must never hit upstream"
        );

        // 2. Per-rule `disable_cache: true` hits upstream every time.
        let q_nc = make_query(0x20, "nocache.test", QTYPE_A);
        let _ = srv.handle_query(&q_nc).await.unwrap();
        let _ = srv.handle_query(&q_nc).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), 2);

        // 3. Per-rule `rewrite_ttl: 42` rewrites answer TTL to 42.
        let q_ttl = make_query(0x21, "ttl.test", QTYPE_A);
        let r_ttl = srv.handle_query(&q_ttl).await.unwrap();
        let ttl_pos = r_ttl.len() - 10;
        assert_eq!(
            u32::from_be_bytes(r_ttl[ttl_pos..ttl_pos + 4].try_into().unwrap()),
            42
        );

        // 4. Per-rule `strategy: "ipv4_only"` returns empty NOERROR for AAAA without hitting upstream.
        let before_v4only = udp_hits.load(Ordering::Relaxed);
        let q_aaaa = make_query(0x22, "v4only.test", QTYPE_AAAA);
        let r_aaaa = srv.handle_query(&q_aaaa).await.unwrap();
        assert_eq!(r_aaaa[3] & 0x0F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([r_aaaa[6], r_aaaa[7]]), 0);
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_v4only);

        // 5. Cache bypass on RD=0, CD=1, and DO=1; separation of EDNS0 vs non-EDNS0.
        let q_std = make_query(0x30, "cached.test", QTYPE_A);
        let before_cache = udp_hits.load(Ordering::Relaxed);
        let _ = srv.handle_query(&q_std).await.unwrap();
        let _ = srv.handle_query(&q_std).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_cache + 1);

        let mut q_rd0 = q_std.clone();
        q_rd0[2] &= !0x01; // RD=0
        let _ = srv.handle_query(&q_rd0).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_cache + 2);

        let mut q_cd1 = q_std.clone();
        q_cd1[3] |= 0x10; // CD=1
        let _ = srv.handle_query(&q_cd1).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_cache + 3);

        // EDNS0 query (without DO) must NOT collide with non-EDNS0 cache key.
        let mut q_edns = q_std.clone();
        q_edns[11] = 1; // ARCOUNT=1
        q_edns.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let _ = srv.handle_query(&q_edns).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_cache + 4);

        // EDNS0 with DO=1 must bypass cache (OPT TTL flags high byte is at `len - 4`).
        let mut q_do = q_edns.clone();
        let do_idx = q_do.len() - 4;
        q_do[do_idx] |= 0x80; // DO=1
        let do_info = inspect_query_edns0(&q_do);
        assert!(do_info.do_bit);
        assert_eq!(do_info.ecs, ClientQueryEcs::None);
        let _ = srv.handle_query(&q_do).await.unwrap();
        assert_eq!(udp_hits.load(Ordering::Relaxed), before_cache + 5);

        // 6. UDP TC=1 automatically falls back to TCP on the same address and returns full reply.
        let q_tc = make_query(0x40, "tc.example", QTYPE_A);
        let r_tc = srv.handle_query(&q_tc).await.unwrap();
        assert_eq!(r_tc[2] & 0x02, 0, "TCP fallback must clear TC=1");
        assert_eq!(&r_tc[r_tc.len() - 4..], &[198, 51, 100, 77]);
        assert_eq!(tcp_hits.load(Ordering::Relaxed), 1);

        // 7. `truncate_dns_reply_for_udp` truncates >512B non-EDNS0 reply with TC=1, preserves EDNS0 <= 1232B.
        let mut big_reply = vec![0u8; 700];
        big_reply[0..2].copy_from_slice(&q_std[0..2]);
        big_reply[2] = 0x81;
        big_reply[3] = 0x80;
        big_reply[5] = 1;
        big_reply[7] = 10;
        let trunc = truncate_dns_reply_for_udp(&q_std, &big_reply);
        assert!(trunc.len() <= 512);
        assert_ne!(trunc[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([trunc[6], trunc[7]]), 0);
        let edns_not_trunc = truncate_dns_reply_for_udp(&q_edns, &big_reply);
        assert_eq!(edns_not_trunc.len(), 700);

        // 8. `select_resolver_server_idx` skips `final_idx` when already in `active_stack`.
        assert_eq!(
            srv.select_resolver_server_idx(None, &["up".to_string()])
                .unwrap(),
            None
        );

        // 9. Bounds & config validation: wire name >253B, TXT >65535B, trailing bytes on ECS,
        //    bad host:port, unknown rule server, unknown final server.
        assert!(encode_dns_wire_name(&format!("{}.test", "a".repeat(254))).is_err());
        assert!(
            parse_predefined_rr(&format!("a.test 60 IN TXT \"{}\"", "x".repeat(66_000))).is_err()
        );
        let ecs = parse_edns_client_subnet("1.2.3.0/24").unwrap();
        let mut q_trailing = q_std.clone();
        q_trailing.push(0x99);
        assert!(try_inject_edns0_client_subnet(&q_trailing, &ecs).is_none());

        assert!(parse_host_port_default("1.1.1.1:notaport", 53).is_err());
        assert!(parse_host_port_default("1.1.1.1:0", 53).is_err());
        assert!(parse_host_port_default("1.1.1.1", 0).is_err());
        assert!(parse_host_port_default("2001:4860:4860::8888", 0).is_err());
        assert!(parse_host_port_default(":53", 53).is_err());
        assert!(parse_host_port_default("1.1.1.1]", 53).is_err());

        // 10. EDNS0 OPT preservation on TC=1 truncation + transport limit cap + ext_rcode detection.
        let mut huge_edns_reply = vec![0u8; 1800];
        huge_edns_reply[0..2].copy_from_slice(&q_edns[0..2]);
        huge_edns_reply[2] = 0x81;
        huge_edns_reply[3] = 0x80;
        huge_edns_reply[5] = 1;
        huge_edns_reply[7] = 12;
        let trunc_edns = truncate_dns_reply_for_udp_with_limit(&q_edns, &huge_edns_reply, 1472);
        assert!(trunc_edns.len() <= 1232);
        assert_ne!(trunc_edns[2] & 0x02, 0);
        assert_eq!(
            u16::from_be_bytes([trunc_edns[10], trunc_edns[11]]),
            1,
            "truncated EDNS0 reply must preserve OPT RR (ARCOUNT=1)"
        );
        assert_eq!(trunc_edns[trunc_edns.len() - 11], 0x00);
        assert_eq!(
            u16::from_be_bytes([
                trunc_edns[trunc_edns.len() - 10],
                trunc_edns[trunc_edns.len() - 9]
            ]),
            41
        );

        // Non-zero EDNS version (`version = 1` at `len - 5`), non-root OPT owner, and BADVERS (`ext_rcode = 1`)
        let mut q_edns_v1 = q_edns.clone();
        let ver_idx = q_edns_v1.len() - 5;
        q_edns_v1[ver_idx] = 1;
        assert_eq!(
            inspect_query_edns0(&q_edns_v1).ecs,
            ClientQueryEcs::Malformed
        );

        let mut badvers_reply = build_empty_rcode_response(
            &q_edns,
            parse_dns_question(&q_edns).unwrap().2,
            RCODE_NOERROR,
        );
        badvers_reply[11] = 1; // ARCOUNT=1
        badvers_reply.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]); // ext_rcode=1 (BADVERS=16)
        assert_eq!(extract_reply_edns_ext_rcode(&badvers_reply), Some(1));

        // Trailing OPT stripping on synthesized ECS replies
        let mut opt_reply = badvers_reply.clone();
        assert!(strip_trailing_edns0_opt(&mut opt_reply));
        assert_eq!(u16::from_be_bytes([opt_reply[10], opt_reply[11]]), 0);
        assert_eq!(extract_reply_edns_ext_rcode(&opt_reply), Some(0));

        // Non-EDNS0 client with server `client_subnet` receiving upstream BADVERS (ext_rcode=1,
        // header RCODE=0) must receive SERVFAIL (never stripped NOERROR) and must NOT be cached.
        let badvers_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let badvers_addr = badvers_sock.local_addr().unwrap();
        let badvers_hits = Arc::new(AtomicUsize::new(0));
        let badvers_hits_bg = Arc::clone(&badvers_hits);
        let badvers_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = badvers_sock.recv_from(&mut buf).await {
                badvers_hits_bg.fetch_add(1, Ordering::Relaxed);
                let pkt = &buf[..n];
                if let Some((_, _, qend)) = parse_dns_question(pkt) {
                    let mut rep = build_empty_rcode_response(pkt, qend, RCODE_NOERROR);
                    rep[11] = 1; // ARCOUNT=1
                    rep.extend_from_slice(&[
                        0x00, 0x00, 0x29, 0x04, 0xd0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ]); // ext_rcode=1 (BADVERS=16)
                    let _ = badvers_sock.send_to(&rep, peer).await;
                }
            }
        });
        let ecs_cfg: DnsConfig = serde_json::from_str(&format!(
            r#"{{
                "servers": [
                    {{"tag": "ecs-up", "type": "udp", "server": "127.0.0.1", "server_port": {}, "client_subnet": "203.0.113.0/24"}}
                ],
                "final": "ecs-up"
            }}"#,
            badvers_addr.port()
        ))
        .unwrap();
        let ecs_srv = DnsServer::from_config(&ecs_cfg, None, None).unwrap();
        let q_plain = make_query(0x55, "badvers.test", QTYPE_A);
        let r_bv1 = ecs_srv.handle_query(&q_plain).await.unwrap();
        assert_eq!(r_bv1[3] & 0x0F, RCODE_SERVFAIL);
        let r_bv2 = ecs_srv.handle_query(&q_plain).await.unwrap();
        assert_eq!(r_bv2[3] & 0x0F, RCODE_SERVFAIL);
        assert_eq!(
            badvers_hits.load(Ordering::Relaxed),
            2,
            "BADVERS on synthesized ECS must not be cached"
        );
        badvers_task.abort();

        let bad_rule_srv: DnsConfig = serde_json::from_str(
            r#"{"servers":[{"tag":"up","type":"udp","server":"1.1.1.1"}],"rules":[{"domain":["a.test"],"server":"missing"}]}"#,
        )
        .unwrap();
        assert!(DnsServer::from_config(&bad_rule_srv, None, None).is_err());

        let bad_final: DnsConfig = serde_json::from_str(
            r#"{"servers":[{"tag":"up","type":"udp","server":"1.1.1.1"}],"final":"missing"}"#,
        )
        .unwrap();
        assert!(DnsServer::from_config(&bad_final, None, None).is_err());

        udp_task.abort();
        tcp_task.abort();
    }
}
