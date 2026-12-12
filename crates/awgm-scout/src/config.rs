use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::{Result, bail};
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::crypto::{
    SplitMix64, WgIdentity, blake2s256, decode_base64_lenient, decode_hex_lenient, decode_key_32,
    zeroize_bytes, zeroize_string,
};

pub const SCOUT_VERSION: &str = "1.0.0";
pub const MAX_STDIN_BYTES: usize = 8 << 20;
pub const MAX_LIST: usize = 256;
pub const MAX_CONCURRENCY: usize = 1024;
pub const MAX_MASQUE_CONCURRENCY: usize = 32;
pub const DEFAULT_PEER_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
pub const DEFAULT_TG_IP: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 50);

pub const MASQUE_DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const MASQUE_DEFAULT_H3_ENDPOINT: &str = "162.159.198.1";
pub const MASQUE_DEFAULT_H2_ENDPOINT: &str = "162.159.198.2";
pub const MASQUE_DEFAULT_PORT: u16 = 443;
pub const MASQUE_FALLBACK_SNIS: &[&str] = &[
    MASQUE_DEFAULT_SNI,
    "yandex.ru",
    "vk.com",
    "ozon.ru",
    "max.ru",
    "cloudflare.com",
];

pub const DEFAULT_PREFIXES: &[&str] = &[
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "8.6.112.0/24",
    "8.34.70.0/24",
    "8.34.146.0/24",
    "8.35.211.0/24",
    "8.39.125.0/24",
    "8.39.204.0/24",
    "8.39.214.0/24",
    "8.47.69.0/24",
];

pub const DEFAULT_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoutMode {
    Wg,
    Masque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint4 {
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl fmt::Display for Endpoint4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.ip, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix4 {
    pub net: u32,
    pub bits: u8,
}

#[derive(Debug, Clone, Default)]
pub struct AwgConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub init_pkts: [Option<Vec<u8>>; 5],
}

#[derive(Clone)]
pub struct WgTargetSpec {
    pub endpoint: Endpoint4,
    pub private_key: Option<[u8; 32]>,
    pub peer_public_key: Option<[u8; 32]>,
    pub preshared_key: Option<[u8; 32]>,
    pub tunnel_ip: Option<Ipv4Addr>,
    pub reserved: Option<[u8; 3]>,
    pub label: Option<String>,
}

impl Drop for WgTargetSpec {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.private_key {
            zeroize_bytes(k);
        }
        if let Some(ref mut k) = self.preshared_key {
            zeroize_bytes(k);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueTransport {
    H3,
    H2,
}

impl MasqueTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H3 => "h3",
            Self::H2 => "h2",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "h3" | "http3" => Ok(Self::H3),
            "h2" | "http2" => Ok(Self::H2),
            other => {
                bail!("masque transport: expected 'h3'/'http3' or 'h2'/'http2', got '{other}'")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueCandidate {
    pub transport: MasqueTransport,
    pub endpoint: String,
    pub port: u16,
    pub sni: String,
    pub label: Option<String>,
}

impl MasqueCandidate {
    pub fn endpoint_with_port(&self) -> String {
        if self.endpoint.contains(':') && !self.endpoint.starts_with('[') {
            format!("[{}]:{}", self.endpoint, self.port)
        } else {
            format!("{}:{}", self.endpoint, self.port)
        }
    }
}

pub struct MasqueConfig {
    pub private_key: Option<String>,
    pub endpoint_pub_key: Option<String>,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<String>,
    pub mtu: u32,
    pub connect_uri: Option<String>,
    pub candidates: Vec<MasqueCandidate>,
}

impl Drop for MasqueConfig {
    fn drop(&mut self) {
        if let Some(s) = self.private_key.take() {
            zeroize_string(s);
        }
    }
}

#[derive(Clone, Default)]
struct ExcludeLookup {
    wildcards: HashSet<Ipv4Addr>,
    exact: HashSet<Endpoint4>,
}

impl ExcludeLookup {
    fn from_slice(exclude_endpoints: &[Endpoint4]) -> Self {
        let mut wildcards = HashSet::new();
        let mut exact = HashSet::new();
        for &ex in exclude_endpoints {
            if ex.port == 0 {
                wildcards.insert(ex.ip);
            } else {
                exact.insert(ex);
            }
        }
        Self { wildcards, exact }
    }

    #[inline]
    fn contains(&self, ep: Endpoint4) -> bool {
        self.wildcards.contains(&ep.ip) || self.exact.contains(&ep)
    }
}

pub struct ScoutConfig {
    pub mode: ScoutMode,
    pub private_key: Option<[u8; 32]>,
    pub peer_public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub tunnel_ip: Ipv4Addr,
    pub reserved: [u8; 3],
    pub targets: Arc<Vec<WgTargetSpec>>,
    pub endpoints: Arc<Vec<Endpoint4>>,
    pub prefixes: Arc<Vec<Prefix4>>,
    pub ports: Arc<Vec<u16>>,
    exclude_endpoints: Vec<Endpoint4>,
    exclude_set: Arc<ExcludeLookup>,
    pub max_candidates: usize,
    pub concurrency: usize,
    pub pps: u32,
    pub timeout_ms: u64,
    pub deadline_ms: u64,
    pub max_hits: usize,
    pub seed: u64,
    pub ifname: String,
    pub fwmark: u32,
    pub awg: AwgConfig,
    pub ping_ip: Ipv4Addr,
    pub probe_trace: bool,
    pub trace_ip: Ipv4Addr,
    pub trace_host: String,
    pub probe_tg: bool,
    pub tg_ip: Ipv4Addr,
    pub exclude_colos: Vec<String>,
    pub allowed_countries: Vec<String>,
    pub max_rtt_ms: u64,
    pub require_trace: bool,
    pub require_tg: bool,
    pub emit_rejects: bool,
    pub durability_pings: usize,
    pub durability_interval_ms: u64,
    pub masque: Option<MasqueConfig>,
}

impl Drop for ScoutConfig {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.private_key {
            zeroize_bytes(k);
        }
        zeroize_bytes(&mut self.preshared_key);
    }
}

/// Resolved WG/AWG candidate pointing to a deduplicated precomputed `WgIdentity`.
#[derive(Clone)]
pub struct WgCandidate {
    pub endpoint: Endpoint4,
    pub identity: Arc<WgIdentity>,
    pub tunnel_ip: Ipv4Addr,
    pub reserved: [u8; 3],
    pub label: Option<String>,
}

fn scrub_value_secrets(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if (k == "private_key" || k == "preshared_key")
                    && let Value::String(s) = val
                {
                    let taken = std::mem::take(s);
                    zeroize_string(taken);
                } else {
                    scrub_value_secrets(val);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_value_secrets(item);
            }
        }
        _ => {}
    }
}

/// Strictly parse an IPv4 dotted quad (no leading/trailing junk, matching `parse_ipv4` in `main.c`).
pub fn parse_ipv4_strict(s: &str) -> Result<Ipv4Addr> {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut octets = [0u8; 4];
    for (part, slot) in octets.iter_mut().enumerate() {
        if idx >= bytes.len() || !bytes[idx].is_ascii_digit() {
            bail!("invalid IPv4 address '{s}'");
        }
        let mut val: u32 = 0;
        let mut nd = 0usize;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            val = val * 10 + u32::from(bytes[idx] - b'0');
            nd += 1;
            idx += 1;
            if nd > 3 || val > 255 {
                bail!("invalid IPv4 address '{s}'");
            }
        }
        *slot = val as u8;
        if part < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                bail!("invalid IPv4 address '{s}'");
            }
            idx += 1;
        }
    }
    if idx != bytes.len() {
        bail!("invalid IPv4 address '{s}'");
    }
    Ok(Ipv4Addr::from(octets))
}

pub fn parse_endpoint4(s: &str, allow_noport: bool) -> Result<Endpoint4> {
    if let Some((ip_s, port_s)) = s.split_once(':') {
        let ip = parse_ipv4_strict(ip_s)?;
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid endpoint port in '{s}'");
        }
        let port: u32 = port_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid endpoint port in '{s}'"))?;
        if !(1..=65535).contains(&port) {
            bail!("endpoint port out of range in '{s}'");
        }
        Ok(Endpoint4 {
            ip,
            port: port as u16,
        })
    } else if allow_noport {
        let ip = parse_ipv4_strict(s)?;
        Ok(Endpoint4 { ip, port: 0 })
    } else {
        bail!("expected \"ipv4:port\", got '{s}'");
    }
}

pub fn parse_prefix4(s: &str) -> Result<Prefix4> {
    let (ip_s, bits) = if let Some((a, b)) = s.split_once('/') {
        if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
            bail!("invalid CIDR prefix '{s}'");
        }
        let bits: u8 = b
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid CIDR prefix '{s}'"))?;
        (a, bits)
    } else {
        (s, 32u8)
    };
    if !(8..=32).contains(&bits) {
        bail!("prefix '{s}': expected IPv4 CIDR (>= /8)");
    }
    let ip = parse_ipv4_strict(ip_s)?;
    let mut net = u32::from(ip);
    if bits < 32 {
        let mask = !((1u32 << (32 - bits)) - 1u32);
        net &= mask;
    }
    Ok(Prefix4 { net, bits })
}

fn cfg_int(o: &Map<String, Value>, k: &str, def: i64, lo: i64, hi: i64) -> Result<i64> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(def),
        Some(Value::Number(n)) => {
            let val = if let Some(v) = n.as_i64() {
                v
            } else if let Some(v) = n.as_u64() {
                if v > i64::MAX as u64 {
                    bail!("{k}: out of range [{lo}..{hi}]");
                }
                v as i64
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() || f < lo as f64 || f > hi as f64 {
                    bail!("{k}: out of range [{lo}..{hi}]");
                }
                f as i64
            } else {
                bail!("{k}: expected number");
            };
            if val < lo || val > hi {
                bail!("{k}: out of range [{lo}..{hi}]");
            }
            Ok(val)
        }
        Some(_) => bail!("{k}: expected number"),
    }
}

fn cfg_bool(o: &Map<String, Value>, k: &str, def: bool) -> Result<bool> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(def),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("{k}: expected boolean"),
    }
}

fn cfg_str<'a>(o: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => bail!("{k}: expected string"),
    }
}

fn cfg_arr<'a>(o: &'a Map<String, Value>, k: &str) -> Result<Option<&'a Vec<Value>>> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a)),
        Some(_) => bail!("{k}: expected array"),
    }
}

fn cfg_ip(o: &Map<String, Value>, k: &str, def: &str) -> Result<Ipv4Addr> {
    let s = cfg_str(o, k)?.unwrap_or(def);
    parse_ipv4_strict(s).map_err(|_| anyhow::anyhow!("{k}: invalid IPv4 address '{s}'"))
}

fn parse_reserved_value(v: &Value) -> Result<[u8; 3]> {
    let mut out = [0u8; 3];
    match v {
        Value::Null => Ok(out),
        Value::Array(arr) => {
            if arr.is_empty() {
                return Ok(out);
            }
            if arr.len() != 3 {
                bail!("reserved: expected 3 numbers");
            }
            for (i, item) in arr.iter().enumerate() {
                let Some(n) = item.as_f64() else {
                    bail!("reserved: values must be 0..255");
                };
                if !n.is_finite() || !(0.0..=255.0).contains(&n) {
                    bail!("reserved: values must be 0..255");
                }
                out[i] = n as u8;
            }
            Ok(out)
        }
        Value::String(s) => {
            if s.is_empty() {
                return Ok(out);
            }
            let bytes = decode_base64_lenient(s)
                .map_err(|_| anyhow::anyhow!("reserved: base64 must decode to 3 bytes"))?;
            if bytes.len() != 3 {
                bail!("reserved: base64 must decode to 3 bytes");
            }
            out.copy_from_slice(&bytes);
            Ok(out)
        }
        _ => bail!("reserved: expected array"),
    }
}

fn parse_codes(o: &Map<String, Value>, k: &str) -> Result<Vec<String>> {
    let Some(arr) = cfg_arr(o, k)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        if out.len() >= MAX_LIST {
            break;
        }
        let Some(s) = item.as_str() else {
            bail!("{k}: expected strings");
        };
        if s.is_empty() {
            continue;
        }
        if s.len() > 7 {
            bail!("{k}: code too long '{s}'");
        }
        out.push(s.to_ascii_uppercase());
    }
    Ok(out)
}

fn parse_optional_label(o: &Map<String, Value>, ctx: &str) -> Result<Option<String>> {
    let Some(raw) = cfg_str(o, "label")? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 64 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("{ctx}.label: invalid label");
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_sni(s: &str, field: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty()
        || t.len() > 255
        || t.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        bail!("{field}: invalid SNI '{s}'");
    }
    Ok(t.to_string())
}

fn validate_masque_host(s: &str, field: &str) -> Result<String> {
    let t = s.trim();
    if t.is_empty()
        || t.len() > 255
        || t.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'[' || b == b']')
    {
        bail!("{field}: invalid endpoint host '{s}'");
    }
    if t.contains(':') && t.parse::<std::net::Ipv6Addr>().is_err() {
        bail!("{field}: invalid endpoint host '{s}'");
    }
    Ok(t.to_string())
}

/// Strip an optional `:port` suffix (including Cloudflare API `:0`) from a MASQUE endpoint host.
fn parse_masque_host_only(raw: &str, field: &str) -> Result<String> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            bail!("{field}: invalid bracketed IPv6 endpoint '{raw}'");
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("{field}: bracketed endpoint must be a valid IPv6 address '{raw}'");
        }
        if !tail.is_empty() {
            let Some(port_s) = tail.strip_prefix(':') else {
                bail!("{field}: invalid endpoint '{raw}'");
            };
            if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
                bail!("{field}: invalid endpoint port in '{raw}'");
            }
            let _port: u16 = port_s
                .parse()
                .map_err(|_| anyhow::anyhow!("{field}: invalid endpoint port in '{raw}'"))?;
        }
        return validate_masque_host(host, field);
    }
    if t.matches(':').count() == 1
        && let Some((host, port_s)) = t.rsplit_once(':')
    {
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("{field}: invalid endpoint port in '{raw}'");
        }
        let _port: u16 = port_s
            .parse()
            .map_err(|_| anyhow::anyhow!("{field}: invalid endpoint port in '{raw}'"))?;
        return validate_masque_host(host, field);
    }
    validate_masque_host(t, field)
}

fn parse_ipv4_or_cidr_strict(s: &str, field: &str) -> Result<Ipv4Addr> {
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("{field}: invalid IPv4 CIDR '{s}'");
        }
        let pfx: u8 = pfx_s
            .parse()
            .map_err(|_| anyhow::anyhow!("{field}: invalid IPv4 CIDR '{s}'"))?;
        if pfx > 32 {
            bail!("{field}: invalid IPv4 CIDR '{s}'");
        }
        parse_ipv4_strict(ip_s).map_err(|_| anyhow::anyhow!("{field}: invalid IPv4 address '{s}'"))
    } else {
        parse_ipv4_strict(s).map_err(|_| anyhow::anyhow!("{field}: invalid IPv4 address '{s}'"))
    }
}

fn parse_targets(o: &Map<String, Value>) -> Result<Vec<WgTargetSpec>> {
    let Some(arr) = cfg_arr(o, "targets")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            bail!("targets[{i}]: expected object");
        };
        let ep_str = cfg_str(obj, "endpoint")?
            .ok_or_else(|| anyhow::anyhow!("targets[{i}].endpoint is required"))?;
        let endpoint = parse_endpoint4(ep_str, false)
            .map_err(|_| anyhow::anyhow!("targets[{i}].endpoint: expected \"ipv4:port\""))?;
        let mut private_key = match cfg_str(obj, "private_key")? {
            Some(s) if !s.is_empty() => Some(Zeroizing::new(decode_key_32(s).map_err(|_| {
                anyhow::anyhow!("targets[{i}].private_key: expected 32-byte base64 key")
            })?)),
            _ => None,
        };
        let peer_public_key = match cfg_str(obj, "peer_public_key")? {
            Some(s) if !s.is_empty() => Some(decode_key_32(s).map_err(|_| {
                anyhow::anyhow!("targets[{i}].peer_public_key: expected 32-byte base64 key")
            })?),
            _ => None,
        };
        let mut preshared_key = match cfg_str(obj, "preshared_key")? {
            Some(s) if !s.is_empty() => Some(Zeroizing::new(decode_key_32(s).map_err(|_| {
                anyhow::anyhow!("targets[{i}].preshared_key: expected 32-byte base64 key")
            })?)),
            _ => None,
        };
        let tunnel_ip = match cfg_str(obj, "tunnel_ip")? {
            Some(s) if !s.is_empty() => Some(parse_ipv4_strict(s).map_err(|_| {
                anyhow::anyhow!("targets[{i}].tunnel_ip: invalid IPv4 address '{s}'")
            })?),
            _ => None,
        };
        let reserved = match obj.get("reserved") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_reserved_value(v)?),
        };
        let label = parse_optional_label(obj, &format!("targets[{i}]"))?;
        out.push(WgTargetSpec {
            endpoint,
            private_key: private_key.take().map(|mut z| std::mem::take(&mut *z)),
            peer_public_key,
            preshared_key: preshared_key.take().map(|mut z| std::mem::take(&mut *z)),
            tunnel_ip,
            reserved,
            label,
        });
    }
    Ok(out)
}

fn parse_masque_config(root: &Map<String, Value>, max_candidates: usize) -> Result<MasqueConfig> {
    let mobj = match root.get("masque") {
        None | Some(Value::Null) => root,
        Some(Value::Object(m)) => m,
        Some(_) => bail!("masque: expected object"),
    };

    let m_pk = cfg_str(mobj, "private_key")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let r_pk = cfg_str(root, "private_key")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let private_key_ref = m_pk.or(r_pk);
    let endpoint_pub_key = cfg_str(mobj, "endpoint_pub_key")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let m_v4 = cfg_str(mobj, "ipv4")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let r_v4 = cfg_str(root, "tunnel_ip")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ipv4_str = m_v4.or(r_v4).unwrap_or("172.16.0.2");
    let ipv4 = parse_ipv4_or_cidr_strict(ipv4_str, "masque.ipv4")?;
    let ipv6 = cfg_str(mobj, "ipv6")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mtu = cfg_int(mobj, "mtu", 1280, 576, 9000)? as u32;
    let connect_uri = cfg_str(mobj, "connect_uri")?
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut candidates = Vec::new();
    if let Some(arr) = cfg_arr(mobj, "candidates")? {
        for (i, item) in arr.iter().enumerate() {
            if candidates.len() >= max_candidates {
                break;
            }
            let Some(obj) = item.as_object() else {
                bail!("masque.candidates[{i}]: expected object");
            };
            let tr_raw = cfg_str(obj, "transport")?.unwrap_or("h3");
            let transport = MasqueTransport::parse(tr_raw)?;
            let default_ep = match transport {
                MasqueTransport::H3 => MASQUE_DEFAULT_H3_ENDPOINT,
                MasqueTransport::H2 => MASQUE_DEFAULT_H2_ENDPOINT,
            };
            let ep_raw = cfg_str(obj, "endpoint")?.unwrap_or(default_ep);
            let (host, port_from_ep) = split_masque_endpoint_port(ep_raw)?;
            let host = validate_masque_host(&host, &format!("masque.candidates[{i}].endpoint"))?;
            let port_default = i64::from(port_from_ep.unwrap_or(MASQUE_DEFAULT_PORT));
            let port = cfg_int(obj, "port", port_default, 1, 65535)? as u16;
            let sni_raw = cfg_str(obj, "sni")?.unwrap_or(MASQUE_DEFAULT_SNI);
            let sni = validate_sni(sni_raw, &format!("masque.candidates[{i}].sni"))?;
            let label = parse_optional_label(obj, &format!("masque.candidates[{i}]"))?;
            candidates.push(MasqueCandidate {
                transport,
                endpoint: host,
                port,
                sni,
                label,
            });
        }
    } else {
        // Auto-expand from transport / snis / ports / endpoint_v4 / endpoint_h2_v4
        let transports: Vec<MasqueTransport> = match cfg_str(mobj, "transport")?
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => vec![MasqueTransport::H3, MasqueTransport::H2],
            Some(raw) if raw.eq_ignore_ascii_case("auto") => {
                vec![MasqueTransport::H3, MasqueTransport::H2]
            }
            Some(raw) => vec![MasqueTransport::parse(raw)?],
        };

        let cap = max_candidates.min(256);

        let mut snis: Vec<String> = Vec::new();
        let mut seen_snis: HashSet<String> = HashSet::new();
        if let Some(arr) = cfg_arr(mobj, "snis")? {
            for (i, v) in arr.iter().enumerate() {
                let Some(s) = v.as_str() else {
                    bail!("masque.snis[{i}]: expected string");
                };
                let valid = validate_sni(s, &format!("masque.snis[{i}]"))?;
                if snis.len() < cap && seen_snis.insert(valid.to_ascii_lowercase()) {
                    snis.push(valid);
                }
            }
        }
        if snis.is_empty() {
            snis.extend(MASQUE_FALLBACK_SNIS.iter().map(|s| (*s).to_string()));
        }

        let mut ports: Vec<u16> = Vec::new();
        let mut seen_ports: HashSet<u16> = HashSet::new();
        let m_ports = cfg_arr(mobj, "ports")?.filter(|a| !a.is_empty());
        let r_ports = cfg_arr(root, "ports")?.filter(|a| !a.is_empty());
        if let Some(arr) = m_ports.or(r_ports) {
            for (i, v) in arr.iter().enumerate() {
                let Some(n) = v.as_f64() else {
                    bail!("ports[{i}]: expected 1..65535");
                };
                if !n.is_finite() || !(1.0..=65535.0).contains(&n) {
                    bail!("ports[{i}]: expected 1..65535");
                }
                let p = n as u16;
                if ports.len() < cap && seen_ports.insert(p) {
                    ports.push(p);
                }
            }
        }
        if ports.is_empty() {
            ports.push(MASQUE_DEFAULT_PORT);
        }

        let h3_raw = cfg_str(mobj, "endpoint_v4")?
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(MASQUE_DEFAULT_H3_ENDPOINT);
        let h3_host = parse_masque_host_only(h3_raw, "masque.endpoint_v4")?;
        let h2_raw = cfg_str(mobj, "endpoint_h2_v4")?
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(MASQUE_DEFAULT_H2_ENDPOINT);
        let h2_host = parse_masque_host_only(h2_raw, "masque.endpoint_h2_v4")?;

        'outer: for &port in &ports {
            for sni in &snis {
                for &tr in &transports {
                    if candidates.len() >= cap {
                        break 'outer;
                    }
                    let endpoint = match tr {
                        MasqueTransport::H3 => h3_host.clone(),
                        MasqueTransport::H2 => h2_host.clone(),
                    };
                    candidates.push(MasqueCandidate {
                        transport: tr,
                        endpoint,
                        port,
                        sni: sni.clone(),
                        label: None,
                    });
                }
            }
        }
    }

    Ok(MasqueConfig {
        private_key: private_key_ref.map(str::to_string),
        endpoint_pub_key,
        ipv4,
        ipv6,
        mtu,
        connect_uri,
        candidates,
    })
}

fn split_masque_endpoint_port(raw: &str) -> Result<(String, Option<u16>)> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            bail!("invalid bracketed IPv6 endpoint '{raw}'");
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("bracketed endpoint must be a valid IPv6 address '{raw}'");
        }
        if tail.is_empty() {
            return Ok((host.to_string(), None));
        }
        let Some(port_s) = tail.strip_prefix(':') else {
            bail!("invalid endpoint '{raw}'");
        };
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid endpoint port in '{raw}'");
        }
        let port: u16 = port_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid endpoint port in '{raw}'"))?;
        if port == 0 {
            bail!("endpoint port must be 1..65535");
        }
        return Ok((host.to_string(), Some(port)));
    }
    if t.matches(':').count() == 1
        && let Some((host, port_s)) = t.rsplit_once(':')
    {
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid endpoint port in '{raw}'");
        }
        let port: u16 = port_s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid endpoint port in '{raw}'"))?;
        if port == 0 {
            bail!("endpoint port must be 1..65535");
        }
        return Ok((host.to_string(), Some(port)));
    }
    Ok((t.to_string(), None))
}

/// Parse raw stdin bytes into a validated `ScoutConfig`, scrubbing secret strings from the JSON DOM.
pub fn parse_config_bytes(raw: &[u8]) -> Result<ScoutConfig> {
    if raw.len() > MAX_STDIN_BYTES {
        bail!("config exceeds maximum size of {MAX_STDIN_BYTES} bytes");
    }
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let mut de = serde_json::Deserializer::from_slice(slice);
    let mut root = Value::deserialize(&mut de).map_err(|e| anyhow::anyhow!("invalid JSON: {e}"))?;
    let end_res = de
        .end()
        .map_err(|e| anyhow::anyhow!("trailing data after JSON config: {e}"));
    if let Err(e) = end_res {
        scrub_value_secrets(&mut root);
        return Err(e);
    }

    let res = parse_config_value(&root);
    scrub_value_secrets(&mut root);
    res
}

use serde::Deserialize;

#[cfg(target_pointer_width = "32")]
pub const MAX_SCOUT_CANDIDATES: usize = 32_768;
#[cfg(not(target_pointer_width = "32"))]
pub const MAX_SCOUT_CANDIDATES: usize = 131_072;

fn parse_config_value(root: &Value) -> Result<ScoutConfig> {
    let Some(o) = root.as_object() else {
        bail!("config must be a JSON object");
    };

    let mode = match cfg_str(o, "mode")?.map(str::trim) {
        None | Some("") | Some("wg") | Some("awg") => ScoutMode::Wg,
        Some(s) if s.eq_ignore_ascii_case("wg") || s.eq_ignore_ascii_case("awg") => ScoutMode::Wg,
        Some(s) if s.eq_ignore_ascii_case("masque") => ScoutMode::Masque,
        Some(other) => bail!("mode: expected 'wg' or 'masque', got '{other}'"),
    };

    let max_candidates =
        cfg_int(o, "max_candidates", 1500, 1, MAX_SCOUT_CANDIDATES as i64)? as usize;
    let (default_conc, max_conc) = if mode == ScoutMode::Masque {
        (4, MAX_MASQUE_CONCURRENCY as i64)
    } else {
        (48, MAX_CONCURRENCY as i64)
    };
    let concurrency = cfg_int(o, "concurrency", default_conc, 1, max_conc)? as usize;
    let pps = cfg_int(o, "pps", 200, 0, 100_000)? as u32;
    let default_timeout = if mode == ScoutMode::Masque {
        6000
    } else {
        1500
    };
    let timeout_ms = cfg_int(o, "timeout_ms", default_timeout, 100, 60_000)? as u64;
    let deadline_ms = cfg_int(o, "deadline_ms", 180_000, 0, 86_400_000)? as u64;
    let max_hits = cfg_int(o, "max_hits", 10, 1, 1_000_000)? as usize;

    let seed: u64 = match o.get("seed") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                if u >= (1u64 << 63) {
                    bail!("seed: out of range");
                }
                u
            } else if let Some(i) = n.as_i64() {
                if i < 0 {
                    bail!("seed: out of range");
                }
                i as u64
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() || !(0.0..9223372036854775808.0).contains(&f) {
                    bail!("seed: out of range");
                }
                f as u64
            } else {
                bail!("seed: expected number");
            }
        }
        Some(_) => bail!("seed: expected number"),
    };

    let ifname = cfg_str(o, "ifname")?.unwrap_or("").to_string();
    if ifname.len() > 15 || ifname.as_bytes().contains(&0) {
        bail!("ifname too long");
    }
    let fwmark = cfg_int(o, "fwmark", 0, 0, i64::from(u32::MAX))? as u32;

    let ping_ip = cfg_ip(o, "ping_ip", "1.1.1.1")?;
    let probe_trace = cfg_bool(o, "probe_trace", true)?;
    let trace_ip = cfg_ip(o, "trace_ip", "104.16.132.229")?;
    let trace_host_raw = cfg_str(o, "trace_host")?.unwrap_or("cp.cloudflare.com");
    let trace_host = if trace_host_raw.is_empty() {
        "cp.cloudflare.com".to_string()
    } else {
        trace_host_raw.to_string()
    };
    if trace_host.len() >= 256
        || trace_host
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b' ' || b == 0)
    {
        bail!("trace_host invalid");
    }

    let mut probe_tg = cfg_bool(o, "probe_tg", false)?;
    let exclude_colos = if o.contains_key("exclude_colos") {
        parse_codes(o, "exclude_colos")?
    } else {
        vec!["DME".to_string()]
    };
    let allowed_countries = parse_codes(o, "allowed_countries")?;
    let max_rtt_ms = cfg_int(o, "max_rtt_ms", 0, 0, 600_000)? as u64;
    let mut require_trace = cfg_bool(o, "require_trace", true)?;
    let require_tg = cfg_bool(o, "require_tg", false)?;
    let emit_rejects = cfg_bool(o, "emit_rejects", false)?;
    let durability_pings = cfg_int(o, "durability_pings", 8, 0, 16)? as usize;
    let durability_interval_ms = cfg_int(o, "durability_interval_ms", 180, 40, 2000)? as u64;

    if require_tg {
        probe_tg = true;
    }
    if !probe_trace {
        require_trace = false;
    }

    let mut private_key: Option<Zeroizing<[u8; 32]>> = None;
    let mut peer_public_key = decode_key_32(DEFAULT_PEER_PUBKEY)?;
    let mut preshared_key = Zeroizing::new([0u8; 32]);
    let mut tunnel_ip = Ipv4Addr::new(172, 16, 0, 2);
    let mut reserved = [0u8; 3];
    let mut targets = Vec::new();
    let mut endpoints = Vec::new();
    let mut prefixes = Vec::new();
    let mut ports = Vec::new();
    let mut exclude_endpoints = Vec::new();
    let mut awg = AwgConfig::default();
    let mut masque = None;

    match mode {
        ScoutMode::Wg => {
            targets = parse_targets(o)?;
            let all_targets_have_priv =
                !targets.is_empty() && targets.iter().all(|t| t.private_key.is_some());

            match cfg_str(o, "private_key")? {
                Some(s) if !s.is_empty() => {
                    private_key = Some(Zeroizing::new(decode_key_32(s).map_err(|_| {
                        anyhow::anyhow!("private_key: expected 32-byte base64 key")
                    })?));
                }
                _ => {
                    if !all_targets_have_priv {
                        bail!("private_key is required");
                    }
                }
            }

            let peer_s = cfg_str(o, "peer_public_key")?
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_PEER_PUBKEY);
            peer_public_key = decode_key_32(peer_s)
                .map_err(|_| anyhow::anyhow!("peer_public_key: expected 32-byte base64 key"))?;

            if let Some(psk_s) = cfg_str(o, "preshared_key")?
                && !psk_s.is_empty()
            {
                preshared_key =
                    Zeroizing::new(decode_key_32(psk_s).map_err(|_| {
                        anyhow::anyhow!("preshared_key: expected 32-byte base64 key")
                    })?);
            }

            tunnel_ip = cfg_ip(o, "tunnel_ip", "172.16.0.2")?;
            if let Some(rv) = o.get("reserved") {
                reserved = parse_reserved_value(rv)?;
            }

            if let Some(arr) = cfg_arr(o, "endpoints")? {
                for (i, item) in arr.iter().enumerate() {
                    let Some(s) = item.as_str() else {
                        bail!("endpoints[{i}]: expected \"ipv4:port\"");
                    };
                    endpoints.push(
                        parse_endpoint4(s, false).map_err(|_| {
                            anyhow::anyhow!("endpoints[{i}]: expected \"ipv4:port\"")
                        })?,
                    );
                }
            }

            if let Some(arr) = cfg_arr(o, "prefixes")?
                && !arr.is_empty()
            {
                for (i, item) in arr.iter().enumerate() {
                    let Some(s) = item.as_str() else {
                        bail!("prefixes[{i}]: expected IPv4 CIDR (>= /8)");
                    };
                    prefixes.push(parse_prefix4(s).map_err(|_| {
                        anyhow::anyhow!("prefixes[{i}]: expected IPv4 CIDR (>= /8)")
                    })?);
                }
            } else {
                for p in DEFAULT_PREFIXES {
                    prefixes.push(parse_prefix4(p)?);
                }
            }

            if let Some(arr) = cfg_arr(o, "ports")?
                && !arr.is_empty()
            {
                for (i, item) in arr.iter().enumerate() {
                    let Some(n) = item.as_f64() else {
                        bail!("ports[{i}]: expected 1..65535");
                    };
                    if !n.is_finite() || !(1.0..=65535.0).contains(&n) {
                        bail!("ports[{i}]: expected 1..65535");
                    }
                    ports.push(n as u16);
                }
            } else {
                ports.extend_from_slice(DEFAULT_PORTS);
            }

            if let Some(arr) = cfg_arr(o, "exclude_endpoints")? {
                for (i, item) in arr.iter().enumerate() {
                    let Some(s) = item.as_str() else {
                        bail!("exclude_endpoints[{i}]: expected \"ipv4[:port]\"");
                    };
                    exclude_endpoints.push(parse_endpoint4(s, true).map_err(|_| {
                        anyhow::anyhow!("exclude_endpoints[{i}]: expected \"ipv4[:port]\"")
                    })?);
                }
            }

            match o.get("awg") {
                None | Some(Value::Null) => {}
                Some(Value::Object(aobj)) => {
                    let mut jc = cfg_int(aobj, "jc", 0, 0, 128)? as u16;
                    let mut jmin = cfg_int(aobj, "jmin", 0, 0, 1280)? as u16;
                    let mut jmax = cfg_int(aobj, "jmax", 0, 0, 1280)? as u16;
                    if jmax < jmin {
                        std::mem::swap(&mut jmin, &mut jmax);
                    }
                    if jc > 0 && jmax == 0 {
                        jc = 0;
                    }
                    awg.jc = jc;
                    awg.jmin = jmin;
                    awg.jmax = jmax;
                    if let Some(arr) = cfg_arr(aobj, "i")? {
                        for (idx, item) in arr.iter().take(5).enumerate() {
                            match item {
                                Value::Null => {}
                                Value::String(hs) => {
                                    if hs.is_empty() {
                                        continue;
                                    }
                                    let bytes = decode_hex_lenient(hs, 1400)
                                        .map_err(|e| anyhow::anyhow!("awg.i[{idx}]: {e}"))?;
                                    if !bytes.is_empty() {
                                        awg.init_pkts[idx] = Some(bytes);
                                    }
                                }
                                _ => bail!("awg.i[{idx}]: expected hex string"),
                            }
                        }
                    }
                }
                Some(_) => bail!("awg: expected object"),
            }
        }
        ScoutMode::Masque => {
            masque = Some(parse_masque_config(o, max_candidates)?);
        }
    }

    let exclude_set = Arc::new(ExcludeLookup::from_slice(&exclude_endpoints));
    Ok(ScoutConfig {
        mode,
        private_key: private_key.take().map(|mut z| std::mem::take(&mut *z)),
        peer_public_key,
        preshared_key: std::mem::take(&mut *preshared_key),
        tunnel_ip,
        reserved,
        targets: Arc::new(targets),
        endpoints: Arc::new(endpoints),
        prefixes: Arc::new(prefixes),
        ports: Arc::new(ports),
        exclude_endpoints,
        exclude_set,
        max_candidates,
        concurrency,
        pps,
        timeout_ms,
        deadline_ms,
        max_hits,
        seed,
        ifname,
        fwmark,
        awg,
        ping_ip,
        probe_trace,
        trace_ip,
        trace_host,
        probe_tg,
        tg_ip: DEFAULT_TG_IP,
        exclude_colos,
        allowed_countries,
        max_rtt_ms,
        require_trace,
        require_tg,
        emit_rejects,
        durability_pings,
        durability_interval_ms,
        masque,
    })
}

impl ScoutConfig {
    pub fn exclude_endpoints(&self) -> &[Endpoint4] {
        &self.exclude_endpoints
    }

    pub fn is_excluded(&self, ep: Endpoint4) -> bool {
        self.exclude_set.contains(ep)
    }

    pub fn is_colo_excluded(&self, colo: &str) -> bool {
        let up = colo.to_ascii_uppercase();
        self.exclude_colos.iter().any(|c| c == &up)
    }

    pub fn is_country_allowed(&self, loc: &str) -> bool {
        if self.allowed_countries.is_empty() {
            return true;
        }
        if loc.is_empty() {
            return false;
        }
        let up = loc.to_ascii_uppercase();
        self.allowed_countries.iter().any(|c| c == &up)
    }

    /// Build the exact WG/AWG candidate list and precompute deduplicated `WgIdentity` instances.
    /// Fails early on any degenerate static X25519 key pair (exit code 1).
    pub fn build_wg_candidates(
        &self,
        rng: &mut SplitMix64,
        cancel: &CancellationToken,
    ) -> Result<Vec<WgCandidate>> {
        build_wg_candidates_inner(
            self.private_key.as_ref(),
            &self.peer_public_key,
            &self.preshared_key,
            self.tunnel_ip,
            self.reserved,
            &self.targets,
            &self.endpoints,
            &self.prefixes,
            &self.ports,
            &self.exclude_set,
            self.max_candidates,
            rng,
            cancel,
        )
    }

    /// Async wrapper that offloads heavy candidate construction (`targets > 4`,
    /// `endpoints > 4096`, or prefix space `total > 4096`) to
    /// `tokio::task::spawn_blocking` so Tokio worker threads never stall during scan startup.
    pub async fn build_wg_candidates_async(
        &self,
        rng: &mut SplitMix64,
        cancel: &CancellationToken,
    ) -> Result<Vec<WgCandidate>> {
        let should_offload = if !self.targets.is_empty() {
            self.targets.len() > 4
        } else if !self.endpoints.is_empty() {
            self.endpoints.len() > 4096
        } else {
            total_prefix_space(&self.prefixes, &self.ports) > 4096 || self.max_candidates > 4096
        };
        if !should_offload {
            return self.build_wg_candidates(rng, cancel);
        }

        let private_key = self.private_key.map(Zeroizing::new);
        let peer_public_key = self.peer_public_key;
        let preshared_key = Zeroizing::new(self.preshared_key);
        let tunnel_ip = self.tunnel_ip;
        let reserved = self.reserved;
        let targets = Arc::clone(&self.targets);
        let endpoints = Arc::clone(&self.endpoints);
        let prefixes = Arc::clone(&self.prefixes);
        let ports = Arc::clone(&self.ports);
        let exclude_set = Arc::clone(&self.exclude_set);
        let max_candidates = self.max_candidates;
        let cancel_c = cancel.clone();
        let mut task_rng = std::mem::replace(rng, SplitMix64::new(0));
        let (rng_out, res) = tokio::task::spawn_blocking(move || {
            let res = build_wg_candidates_inner(
                private_key.as_deref(),
                &peer_public_key,
                &preshared_key,
                tunnel_ip,
                reserved,
                &targets,
                &endpoints,
                &prefixes,
                &ports,
                &exclude_set,
                max_candidates,
                &mut task_rng,
                &cancel_c,
            );
            (task_rng, res)
        })
        .await
        .map_err(|e| anyhow::anyhow!("candidate builder task failed: {e}"))?;
        *rng = rng_out;
        res
    }
}

fn total_prefix_space(prefixes: &[Prefix4], ports: &[u16]) -> u64 {
    let n_ports = ports.len() as u64;
    if n_ports == 0 || prefixes.is_empty() {
        return 0;
    }
    let mut hosts: u128 = 0;
    for p in prefixes {
        hosts = hosts.saturating_add(1u128 << (32 - p.bits));
    }
    hosts
        .saturating_mul(u128::from(n_ports))
        .min(u128::from(u64::MAX)) as u64
}

#[allow(clippy::too_many_arguments)]
fn build_wg_candidates_inner(
    private_key: Option<&[u8; 32]>,
    peer_public_key: &[u8; 32],
    preshared_key: &[u8; 32],
    tunnel_ip: Ipv4Addr,
    reserved: [u8; 3],
    targets: &[WgTargetSpec],
    endpoints: &[Endpoint4],
    prefixes: &[Prefix4],
    ports: &[u16],
    exclude_lookup: &ExcludeLookup,
    max_candidates: usize,
    rng: &mut SplitMix64,
    cancel: &CancellationToken,
) -> Result<Vec<WgCandidate>> {
    let mut id_cache: HashMap<[u8; 32], Arc<WgIdentity>> = HashMap::new();
    let mut get_id =
        |priv_k: &[u8; 32], peer_k: &[u8; 32], psk: &[u8; 32]| -> Result<Arc<WgIdentity>> {
            // Hash the credential tuple so plaintext secrets are never stored as HashMap keys.
            let mut key_mat = [0u8; 16 + 32 + 32 + 32];
            key_mat[..16].copy_from_slice(b"awgm-scout-id-v1");
            key_mat[16..48].copy_from_slice(priv_k);
            key_mat[48..80].copy_from_slice(peer_k);
            key_mat[80..112].copy_from_slice(psk);
            let digest = blake2s256(&key_mat);
            zeroize_bytes(&mut key_mat);
            if let Some(existing) = id_cache.get(&digest) {
                return Ok(Arc::clone(existing));
            }
            let id = Arc::new(
                WgIdentity::new(priv_k, peer_k, psk)
                    .map_err(|_| anyhow::anyhow!("invalid key pair (degenerate shared secret)"))?,
            );
            id_cache.insert(digest, Arc::clone(&id));
            Ok(id)
        };

    // Always validate top-level identity when present (matching `main.c:1329`).
    let default_id = if let Some(priv_k) = private_key {
        Some(get_id(priv_k, peer_public_key, preshared_key)?)
    } else {
        None
    };

    if !targets.is_empty() {
        let mut out = Vec::with_capacity(targets.len().min(max_candidates));
        for t in targets {
            if cancel.is_cancelled() || out.len() >= max_candidates {
                break;
            }
            if exclude_lookup.contains(t.endpoint) {
                continue;
            }
            let priv_k = t
                .private_key
                .as_ref()
                .or(private_key)
                .ok_or_else(|| anyhow::anyhow!("private_key is required"))?;
            let peer_k = t.peer_public_key.as_ref().unwrap_or(peer_public_key);
            let psk = t.preshared_key.as_ref().unwrap_or(preshared_key);
            let identity = get_id(priv_k, peer_k, psk)?;
            out.push(WgCandidate {
                endpoint: t.endpoint,
                identity,
                tunnel_ip: t.tunnel_ip.unwrap_or(tunnel_ip),
                reserved: t.reserved.unwrap_or(reserved),
                label: t.label.clone(),
            });
        }
        return Ok(out);
    }

    let default_id = default_id.ok_or_else(|| anyhow::anyhow!("private_key is required"))?;

    if !endpoints.is_empty() {
        let mut out = Vec::with_capacity(endpoints.len().min(max_candidates));
        for &ep in endpoints {
            if cancel.is_cancelled() || out.len() >= max_candidates {
                break;
            }
            if !exclude_lookup.contains(ep) {
                out.push(WgCandidate {
                    endpoint: ep,
                    identity: Arc::clone(&default_id),
                    tunnel_ip,
                    reserved,
                    label: None,
                });
            }
        }
        return Ok(out);
    }

    Ok(sample_prefix_candidates(
        prefixes,
        ports,
        exclude_lookup,
        max_candidates,
        tunnel_ip,
        reserved,
        default_id,
        rng,
        cancel,
    ))
}

#[allow(clippy::too_many_arguments)]
fn sample_prefix_candidates(
    prefixes: &[Prefix4],
    ports: &[u16],
    exclude_lookup: &ExcludeLookup,
    max_candidates: usize,
    tunnel_ip: Ipv4Addr,
    reserved: [u8; 3],
    default_id: Arc<WgIdentity>,
    rng: &mut SplitMix64,
    cancel: &CancellationToken,
) -> Vec<WgCandidate> {
    let n_ports = ports.len() as u64;
    if n_ports == 0 || prefixes.is_empty() {
        return Vec::new();
    }
    let mut prefix_ends = Vec::with_capacity(prefixes.len());
    let mut hosts: u128 = 0;
    for p in prefixes {
        hosts = hosts.saturating_add(1u128 << (32 - p.bits));
        prefix_ends.push(hosts.min(u128::from(u64::MAX)) as u64);
    }
    let total_u128 = hosts.saturating_mul(u128::from(n_ports));
    if total_u128 == 0 {
        return Vec::new();
    }
    let total: u64 = total_u128.min(u128::from(u64::MAX)) as u64;
    let cap = max_candidates
        .min(MAX_SCOUT_CANDIDATES)
        .min(usize::try_from(total).unwrap_or(usize::MAX));

    let index_to_ep = |idx: u64| -> Endpoint4 {
        let port_i = (idx % n_ports) as usize;
        let host = idx / n_ports;
        let p_idx = prefix_ends.partition_point(|&end| end <= host);
        if let Some(p) = prefixes.get(p_idx) {
            let prev_end = if p_idx == 0 {
                0
            } else {
                prefix_ends[p_idx - 1]
            };
            let offset = host - prev_end;
            return Endpoint4 {
                ip: Ipv4Addr::from(p.net.wrapping_add(offset as u32)),
                port: ports[port_i],
            };
        }
        Endpoint4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
        }
    };

    let mut out = Vec::with_capacity(cap);
    if total <= 262_144 {
        let mut all = Vec::with_capacity(total as usize);
        for i in 0..total {
            if cancel.is_cancelled() {
                break;
            }
            let ep = index_to_ep(i);
            if !exclude_lookup.contains(ep) {
                all.push(ep);
            }
        }
        let n = all.len();
        let take = n.min(cap);
        for i in 0..take {
            let j = i + (rng.next_u64() % ((n - i) as u64)) as usize;
            all.swap(i, j);
            out.push(WgCandidate {
                endpoint: all[i],
                identity: Arc::clone(&default_id),
                tunnel_ip,
                reserved,
                label: None,
            });
        }
        return out;
    }

    // Large prefix space: random sampling without replacement via open-addressing hash set.
    let mut hsz: usize = 1;
    while hsz < cap.saturating_mul(2).saturating_add(16) {
        hsz <<= 1;
    }
    let mut set = vec![0u64; hsz];
    let mut attempts = cap.saturating_mul(8).saturating_add(64);
    let mut used = 0usize;
    while out.len() < cap && attempts > 0 && used < hsz / 2 && !cancel.is_cancelled() {
        attempts -= 1;
        let idx = rng.next_u64() % total;
        let key = idx.wrapping_add(1);
        let mut h = ((key.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 20) as usize & (hsz - 1);
        let mut dup = false;
        while set[h] != 0 {
            if set[h] == key {
                dup = true;
                break;
            }
            h = (h + 1) & (hsz - 1);
        }
        if dup {
            continue;
        }
        set[h] = key;
        used += 1;
        let ep = index_to_ep(idx);
        if !exclude_lookup.contains(ep) {
            out.push(WgCandidate {
                endpoint: ep,
                identity: Arc::clone(&default_id),
                tunnel_ip,
                reserved,
                label: None,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn sample_key_b64(fill: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([fill; 32])
    }

    #[test]
    fn exclude_colos_absent_vs_empty_vs_null() {
        let priv_k = sample_key_b64(7);
        let cfg_absent =
            parse_config_bytes(format!(r#"{{"private_key":"{priv_k}"}}"#).as_bytes()).unwrap();
        assert_eq!(cfg_absent.exclude_colos, vec!["DME"]);

        let cfg_empty = parse_config_bytes(
            format!(r#"{{"private_key":"{priv_k}","exclude_colos":[]}}"#).as_bytes(),
        )
        .unwrap();
        assert!(cfg_empty.exclude_colos.is_empty());

        let cfg_null = parse_config_bytes(
            format!(r#"{{"private_key":"{priv_k}","exclude_colos":null}}"#).as_bytes(),
        )
        .unwrap();
        assert!(cfg_null.exclude_colos.is_empty());
    }

    #[test]
    fn strips_utf8_bom_and_rejects_trailing_garbage() {
        let priv_k = sample_key_b64(11);
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice(format!(r#"{{"private_key":"{priv_k}"}}"#).as_bytes());
        assert!(parse_config_bytes(&raw).is_ok());

        raw.extend_from_slice(b" {}");
        assert!(parse_config_bytes(&raw).is_err());
    }

    #[test]
    fn reserved_array_and_base64_and_awg_normalization() {
        let priv_k = sample_key_b64(3);
        let cfg = parse_config_bytes(
            format!(
                r#"{{
                    "private_key":"{priv_k}",
                    "reserved":"AQID",
                    "awg":{{"jc":5,"jmin":400,"jmax":100,"i":[null,"0xdeadbeef",""]}},
                    "require_tg":true,
                    "probe_trace":false
                }}"#
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(cfg.reserved, [1, 2, 3]);
        assert_eq!(cfg.awg.jc, 5);
        assert_eq!(cfg.awg.jmin, 100);
        assert_eq!(cfg.awg.jmax, 400);
        assert_eq!(cfg.awg.init_pkts[0], None);
        assert_eq!(
            cfg.awg.init_pkts[1].as_deref(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
        assert_eq!(cfg.awg.init_pkts[2], None);
        assert!(cfg.probe_tg);
        assert!(!cfg.require_trace);
    }

    #[test]
    fn multi_peer_proton_targets_do_not_require_top_level_private_key() {
        let k1 = sample_key_b64(10);
        let p1 = sample_key_b64(20);
        let k2 = sample_key_b64(30);
        let p2 = sample_key_b64(40);
        let cfg = parse_config_bytes(
            format!(
                r#"{{
                    "targets": [
                        {{"endpoint":"185.159.157.1:51820","private_key":"{k1}","peer_public_key":"{p1}","tunnel_ip":"10.2.0.2","label":"NL-FREE#1"}},
                        {{"endpoint":"185.159.157.2:443","private_key":"{k2}","peer_public_key":"{p2}","label":"JP-FREE#2"}}
                    ]
                }}"#
            )
            .as_bytes(),
        )
        .unwrap();
        let mut rng = SplitMix64::new(1);
        let cands = cfg
            .build_wg_candidates(&mut rng, &CancellationToken::new())
            .unwrap();
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].tunnel_ip, Ipv4Addr::new(10, 2, 0, 2));
        assert_eq!(cands[0].label.as_deref(), Some("NL-FREE#1"));
        assert_eq!(cands[1].tunnel_ip, Ipv4Addr::new(172, 16, 0, 2));
        assert_eq!(cands[1].label.as_deref(), Some("JP-FREE#2"));
    }

    #[test]
    fn masque_mode_auto_expands_candidates() {
        let cfg = parse_config_bytes(
            br#"{"mode":"masque","masque":{"transport":"auto","snis":["consumer-masque.cloudflareclient.com","yandex.ru"],"ports":[443,8443]}}"#,
        )
        .unwrap();
        assert_eq!(cfg.mode, ScoutMode::Masque);
        let m = cfg.masque.as_ref().unwrap();
        assert_eq!(m.candidates.len(), 8);
        assert_eq!(m.candidates[0].transport, MasqueTransport::H3);
        assert_eq!(m.candidates[0].endpoint, MASQUE_DEFAULT_H3_ENDPOINT);
        assert_eq!(m.candidates[1].transport, MasqueTransport::H2);
        assert_eq!(m.candidates[1].endpoint, MASQUE_DEFAULT_H2_ENDPOINT);
    }

    #[test]
    fn masque_endpoint_strips_port_handles_empty_validates_ipv4_cidr_and_caps_concurrency() {
        let cfg = parse_config_bytes(
            br#"{
                "mode":"masque",
                "concurrency":16,
                "masque":{
                    "ipv4":"172.16.0.2/32",
                    "endpoint_v4":"162.159.198.1:0",
                    "endpoint_h2_v4":"",
                    "snis":["consumer-masque.cloudflareclient.com"],
                    "ports":[8443]
                }
            }"#,
        )
        .unwrap();
        let m = cfg.masque.as_ref().unwrap();
        assert_eq!(m.candidates[0].endpoint, "162.159.198.1");
        assert_eq!(m.candidates[0].endpoint_with_port(), "162.159.198.1:8443");
        assert_eq!(m.candidates[1].endpoint, MASQUE_DEFAULT_H2_ENDPOINT);

        assert!(
            parse_config_bytes(br#"{"mode":"masque","masque":{"ipv4":"172.16.0.2/99"}}"#).is_err()
        );
        assert!(
            parse_config_bytes(br#"{"mode":"masque","masque":{"ipv4":"172.16.0.2/foo"}}"#).is_err()
        );
        assert!(parse_config_bytes(br#"{"mode":"masque","concurrency":64}"#).is_err());

        // Empty nested masque fields must fall back to top-level private_key / tunnel_ip / ports
        let fallback_cfg = parse_config_bytes(
            br#"{
                "mode":"masque",
                "private_key":"top-level-key",
                "tunnel_ip":"172.16.0.9",
                "ports":[8443],
                "masque":{
                    "private_key":"",
                    "ipv4":"",
                    "ports":[],
                    "snis":["consumer-masque.cloudflareclient.com"],
                    "transport":"h3"
                }
            }"#,
        )
        .unwrap();
        let fm = fallback_cfg.masque.as_ref().unwrap();
        assert_eq!(fm.private_key.as_deref(), Some("top-level-key"));
        assert_eq!(fm.ipv4, Ipv4Addr::new(172, 16, 0, 9));
        assert_eq!(fm.candidates.len(), 1);
        assert_eq!(fm.candidates[0].port, 8443);

        // Reject malformed multi-colon hosts, stray brackets, and signed "+443" ports
        assert!(
            parse_config_bytes(br#"{"mode":"masque","masque":{"endpoint_v4":"bad::ipv6::addr"}}"#)
                .is_err()
        );
        assert!(
            parse_config_bytes(br#"{"mode":"masque","masque":{"endpoint_v4":"1:2:3"}}"#).is_err()
        );
        assert!(
            parse_config_bytes(br#"{"mode":"masque","masque":{"endpoint_v4":"162.159.198.1]"}}"#)
                .is_err()
        );
        assert!(
            parse_config_bytes(
                br#"{"mode":"masque","masque":{"candidates":[{"transport":"h3","endpoint":"162.159.198.1:+443"}]}}"#
            )
            .is_err()
        );
        // Valid bracketed IPv6 endpoint is accepted cleanly
        let v6_cfg = parse_config_bytes(
            br#"{"mode":"masque","masque":{"candidates":[{"transport":"h3","endpoint":"[2606:4700:103::1]:443"}]}}"#,
        )
        .unwrap();
        assert_eq!(
            v6_cfg.masque.as_ref().unwrap().candidates[0].endpoint_with_port(),
            "[2606:4700:103::1]:443"
        );
    }

    #[test]
    fn rejects_invalid_seed_ifname_trace_host_and_handles_large_excluded_sampling() {
        let priv_k = sample_key_b64(5);
        assert!(
            parse_config_bytes(format!(r#"{{"private_key":"{priv_k}","seed":-1}}"#).as_bytes())
                .is_err()
        );
        assert!(
            parse_config_bytes(format!(r#"{{"private_key":"{priv_k}","seed":1e30}}"#).as_bytes())
                .is_err()
        );
        assert!(
            parse_config_bytes(
                format!(r#"{{"private_key":"{priv_k}","ifname":"123456789012345"}}"#).as_bytes()
            )
            .is_ok()
        );
        assert!(
            parse_config_bytes(
                format!(r#"{{"private_key":"{priv_k}","ifname":"1234567890123456"}}"#).as_bytes()
            )
            .is_err()
        );
        assert!(
            parse_config_bytes(
                format!(r#"{{"private_key":"{priv_k}","trace_host":"a\r\nb"}}"#).as_bytes()
            )
            .is_err()
        );

        // Large space (> 262_144) sampling with exclusions must terminate cleanly and exclude matching endpoints.
        let cfg = parse_config_bytes(
            format!(
                r#"{{
                    "private_key":"{priv_k}",
                    "prefixes":["10.0.0.0/16"],
                    "ports":[500,2408,4500,854,859],
                    "exclude_endpoints":["10.0.0.1","10.0.0.2:500"],
                    "max_candidates":64,
                    "seed":42
                }}"#
            )
            .as_bytes(),
        )
        .unwrap();
        let mut rng = SplitMix64::new(cfg.seed);
        let cands = cfg
            .build_wg_candidates(&mut rng, &CancellationToken::new())
            .unwrap();
        assert_eq!(cands.len(), 64);
        assert!(cands.iter().all(|c| {
            c.endpoint.ip != Ipv4Addr::new(10, 0, 0, 1)
                && !(c.endpoint.ip == Ipv4Addr::new(10, 0, 0, 2) && c.endpoint.port == 500)
        }));

        // Oversized max_candidates (> MAX_SCOUT_CANDIDATES) must be rejected at parse time.
        assert!(
            parse_config_bytes(
                format!(
                    r#"{{"private_key":"{priv_k}","prefixes":["10.0.0.0/8"],"ports":[2408],"max_candidates":{}}}"#,
                    MAX_SCOUT_CANDIDATES + 1
                )
                .as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn masque_snis_and_ports_dedup_is_bounded_and_validates_all_entries() {
        let mut snis = Vec::with_capacity(600);
        for i in 0..600 {
            snis.push(format!("s{i}.example.com"));
        }
        let mut ports = Vec::with_capacity(600);
        for i in 0..600u16 {
            ports.push(1000 + i);
        }
        let raw = serde_json::json!({
            "mode": "masque",
            "max_candidates": 4,
            "masque": {
                "transport": "h3",
                "snis": snis,
                "ports": ports
            }
        })
        .to_string();
        let cfg = parse_config_bytes(raw.as_bytes()).unwrap();
        let m = cfg.masque.as_ref().unwrap();
        assert_eq!(m.candidates.len(), 4);
        assert_eq!(m.candidates[0].sni, "s0.example.com");
        assert_eq!(m.candidates[3].sni, "s3.example.com");

        // Invalid entry beyond the cap must still be rejected during parsing.
        let mut bad_snis: Vec<String> = (0..300).map(|i| format!("ok{i}.example.com")).collect();
        bad_snis.push("bad sni\r\n".to_string());
        let bad_raw = serde_json::json!({
            "mode": "masque",
            "max_candidates": 2,
            "masque": {
                "transport": "h3",
                "snis": bad_snis
            }
        })
        .to_string();
        assert!(parse_config_bytes(bad_raw.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn prefix_partition_point_and_async_offload_match_exclusions() {
        let priv_k = sample_key_b64(0x11);
        let peer_k = sample_key_b64(0x22);

        // 1. Multi-prefix sampling with >4096 total space offloads via spawn_blocking
        //    and maps indices across heterogeneous prefix sizes accurately.
        let cfg = parse_config_bytes(
            format!(
                r#"{{
                    "private_key": "{priv_k}",
                    "peer_public_key": "{peer_k}",
                    "prefixes": ["10.1.0.0/24", "10.2.0.0/23", "10.3.0.0/22"],
                    "ports": [500, 2408, 4500],
                    "exclude_endpoints": ["10.1.0.1", "10.2.0.5:2408"],
                    "max_candidates": 128,
                    "seed": 77
                }}"#
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(cfg.is_excluded(Endpoint4 {
            ip: Ipv4Addr::new(10, 1, 0, 1),
            port: 9999,
        }));
        assert!(cfg.is_excluded(Endpoint4 {
            ip: Ipv4Addr::new(10, 2, 0, 5),
            port: 2408,
        }));
        assert!(!cfg.is_excluded(Endpoint4 {
            ip: Ipv4Addr::new(10, 2, 0, 5),
            port: 500,
        }));

        let mut rng_sync = SplitMix64::new(cfg.seed);
        let mut rng_async = SplitMix64::new(cfg.seed);
        let cancel = CancellationToken::new();
        let sync_cands = cfg.build_wg_candidates(&mut rng_sync, &cancel).unwrap();
        let async_cands = cfg
            .build_wg_candidates_async(&mut rng_async, &cancel)
            .await
            .unwrap();
        assert_eq!(sync_cands.len(), 128);
        assert_eq!(async_cands.len(), 128);
        for (a, b) in sync_cands.iter().zip(async_cands.iter()) {
            assert_eq!(a.endpoint, b.endpoint);
            assert!(!cfg.is_excluded(a.endpoint));
        }

        // 2. >32 targets offloads X25519 identity building onto spawn_blocking without losing exclusions.
        let targets: Vec<serde_json::Value> = (0..40u8)
            .map(|i| {
                serde_json::json!({
                    "endpoint": format!("198.51.100.{}:51820", i + 1),
                    "peer_public_key": sample_key_b64(0x30 + i),
                    "label": format!("t{i}")
                })
            })
            .collect();
        let targets_raw = serde_json::json!({
            "private_key": priv_k,
            "exclude_endpoints": ["198.51.100.1:51820", "198.51.100.2"],
            "targets": targets
        })
        .to_string();
        let cfg_t = parse_config_bytes(targets_raw.as_bytes()).unwrap();
        let mut rng_t = SplitMix64::new(1);
        let cands_t = cfg_t
            .build_wg_candidates_async(&mut rng_t, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(cands_t.len(), 38);
        assert!(cands_t.iter().all(|c| !cfg_t.is_excluded(c.endpoint)));
    }
}
