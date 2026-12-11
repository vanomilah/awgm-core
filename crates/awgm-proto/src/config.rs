use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use anyhow::{Result, bail};
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Accepts either a single string or a list of strings (sing-box JSON idiom).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct StringOrVec(pub Vec<String>);

impl<'de> Deserialize<'de> for StringOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(String),
            Many(Vec<String>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(s) => Ok(StringOrVec(vec![s])),
            OneOrMany::Many(v) => Ok(StringOrVec(v)),
        }
    }
}

/// Accepts either a single u16 or a list of u16 (sing-box `port` rule field).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PortOrVec(pub Vec<u16>);

impl<'de> Deserialize<'de> for PortOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(u16),
            Many(Vec<u16>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(p) => Ok(PortOrVec(vec![p])),
            OneOrMany::Many(v) => Ok(PortOrVec(v)),
        }
    }
}

/// Accepts DNS query type(s) as strings (`"A"`, `"AAAA"`, `"HTTPS"`) or numeric RR codes (`1`, `28`, `65`).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct QueryTypeOrVec(pub Vec<String>);

impl<'de> Deserialize<'de> for QueryTypeOrVec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Atom {
            Str(String),
            Num(u16),
        }
        impl Atom {
            fn into_string(self) -> String {
                match self {
                    Atom::Str(s) => s,
                    Atom::Num(n) => n.to_string(),
                }
            }
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OneOrMany {
            One(Atom),
            Many(Vec<Atom>),
        }
        match OneOrMany::deserialize(deserializer)? {
            OneOrMany::One(a) => Ok(QueryTypeOrVec(vec![a.into_string()])),
            OneOrMany::Many(v) => Ok(QueryTypeOrVec(
                v.into_iter().map(Atom::into_string).collect(),
            )),
        }
    }
}

/// Accepts a u32 integer (`42`), a decimal string (`"42"`), or an inclusive range (`"100-200"`).
/// Empty string parses as `(0, 0)`. Used for AWG `h1..h4`, `content_padding_addition`, and timers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UintRangeField {
    pub min: u32,
    pub max: u32,
}

impl UintRangeField {
    pub const fn single(v: u32) -> Self {
        Self { min: v, max: v }
    }

    pub const fn range(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn is_zero(self) -> bool {
        self.min == 0 && self.max == 0
    }

    pub const fn contains(self, v: u32) -> bool {
        self.min <= v && v <= self.max
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self::single(0));
        }
        if let Some((a, b)) = s.split_once('-') {
            let lo: u32 = a
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid range start in '{raw}'"))?;
            let hi: u32 = b
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid range end in '{raw}'"))?;
            if lo > hi {
                bail!("invalid range '{raw}' (min > max)");
            }
            Ok(Self { min: lo, max: hi })
        } else {
            let v: u32 = s
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid uint value '{raw}'"))?;
            Ok(Self::single(v))
        }
    }
}

impl Serialize for UintRangeField {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_str(&self.min.to_string())
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for UintRangeField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(u32),
            Str(String),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Num(v) => Ok(UintRangeField::single(v)),
            Raw::Str(s) => UintRangeField::parse_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

/// Accepts Cloudflare WARP WireGuard `reserved` as either a 3-byte array `[a, b, c]` or base64 string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedField(pub [u8; 3]);

impl Serialize for ReservedField {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ReservedField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bytes(Vec<u8>),
            Str(String),
        }
        let bytes = match Raw::deserialize(deserializer)? {
            Raw::Bytes(v) => v,
            Raw::Str(s) => {
                let t = s.trim();
                base64::engine::general_purpose::STANDARD
                    .decode(t)
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
                    .map_err(serde::de::Error::custom)?
            }
        };
        if bytes.len() != 3 {
            return Err(serde::de::Error::custom(format!(
                "wireguard reserved must be exactly 3 bytes, got {}",
                bytes.len()
            )));
        }
        Ok(ReservedField([bytes[0], bytes[1], bytes[2]]))
    }
}

/// Top-level `sing-box`-compatible configuration plus optional `endpoints` and `tun_mux` sections.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    pub route: Option<RouteConfig>,
    #[serde(default)]
    pub experimental: Option<ExperimentalConfig>,
    #[serde(default)]
    pub tun_mux: Option<TunMuxConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub timestamp: bool,
}

fn default_log_level() -> String {
    "info".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    #[serde(default)]
    pub fakeip: Option<FakeIpConfig>,
    #[serde(default, rename = "final")]
    pub final_server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub reverse_mapping: bool,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub cache_capacity: Option<usize>,
    #[serde(default)]
    pub client_subnet: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsServerConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, rename = "type")]
    pub server_type: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub address_resolver: Option<String>,
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(default)]
    pub inet4_range: Option<String>,
    #[serde(default)]
    pub inet6_range: Option<String>,
}

impl DnsServerConfig {
    /// Returns true if this DNS server entry declares a FakeIP server (either via sing-box 1.12
    /// `"type": "fakeip"` or legacy `"address": "fakeip"`).
    pub fn is_fakeip_server(&self) -> bool {
        if let Some(st) = self
            .server_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            st.eq_ignore_ascii_case("fakeip")
        } else {
            self.address
                .as_deref()
                .or(self.server.as_deref())
                .map(str::trim)
                .is_some_and(|a| a.eq_ignore_ascii_case("fakeip"))
        }
    }

    pub fn is_rcode_server(&self) -> bool {
        if let Some(st) = self
            .server_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            st.eq_ignore_ascii_case("rcode")
        } else {
            self.address
                .as_deref()
                .or(self.server.as_deref())
                .map(str::trim)
                .is_some_and(|a| {
                    a.as_bytes()
                        .get(..8)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"rcode://"))
                })
        }
    }
}

impl DnsConfig {
    /// Resolves the effective FakeIP configuration across both legacy (`dns.fakeip.enabled: true`)
    /// and sing-box 1.12 typed servers (`{"type": "fakeip", "inet4_range": ..., "inet6_range": ...}`).
    pub fn effective_fakeip_config(&self) -> Option<FakeIpConfig> {
        if let Some(fip) = &self.fakeip {
            return fip.enabled.then(|| fip.clone());
        }
        let srv = self.servers.iter().find(|s| s.is_fakeip_server())?;
        let mut fip = FakeIpConfig {
            enabled: true,
            ..FakeIpConfig::default()
        };
        if let Some(v4) = srv
            .inet4_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fip.inet4_range = v4.to_string();
        }
        if let Some(v6) = srv
            .inet6_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fip.inet6_range = v6.to_string();
        }
        Some(fip)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub domain: StringOrVec,
    #[serde(default)]
    pub domain_suffix: StringOrVec,
    #[serde(default)]
    pub domain_keyword: StringOrVec,
    #[serde(default)]
    pub domain_regex: StringOrVec,
    #[serde(default)]
    pub source_ip_cidr: StringOrVec,
    #[serde(default)]
    pub rule_set: StringOrVec,
    #[serde(default)]
    pub rule_set_ip_cidr_match_source: bool,
    #[serde(default)]
    pub query_type: QueryTypeOrVec,
    #[serde(default)]
    pub outbound: StringOrVec,
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub rcode: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub answer: StringOrVec,
    #[serde(default)]
    pub no_drop: bool,
    #[serde(default)]
    pub client_subnet: Option<String>,
    #[serde(flatten, default)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeIpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_fakeip_v4")]
    pub inet4_range: String,
    #[serde(default = "default_fakeip_v6")]
    pub inet6_range: String,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            inet4_range: default_fakeip_v4(),
            inet6_range: default_fakeip_v6(),
        }
    }
}

fn default_fakeip_v4() -> String {
    "198.18.0.0/15".to_string()
}

fn default_fakeip_v6() -> String {
    "fc00::/18".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundUser {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundConfig {
    #[serde(rename = "type")]
    pub inbound_type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<InboundUser>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub sniff: bool,
    #[serde(default)]
    pub sniff_override_destination: bool,
    #[serde(default)]
    pub domain_strategy: Option<String>,
    // TUN-specific fields (supports both sing-box 1.10+ `address` and legacy `inet4_address`/`inet6_address`)
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub address: StringOrVec,
    #[serde(default)]
    pub inet4_address: StringOrVec,
    #[serde(default)]
    pub inet6_address: StringOrVec,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub udp_timeout: Option<String>,
    #[serde(default)]
    pub external_configuration: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiplexBrutalConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiplexConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub min_streams: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub padding: bool,
    #[serde(default)]
    pub brutal: Option<MultiplexBrutalConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboundConfig {
    #[serde(rename = "type")]
    pub outbound_type: String,
    #[serde(default)]
    pub tag: String,

    // Common dialer options
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, alias = "port")]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: bool,

    // Shadowsocks / Naive / Mieru / FiniteProto credentials
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default, alias = "fp_id", alias = "fp_client_id")]
    pub client_id: Option<String>,
    #[serde(default, alias = "fp_secret", alias = "fp_secret_hex")]
    pub secret: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub udp_over_tcp: Option<serde_json::Value>,

    // NaiveProxy
    #[serde(default, alias = "extra-headers")]
    pub extra_headers: HashMap<String, String>,
    #[serde(default, alias = "insecure-concurrency")]
    pub insecure_concurrency: Option<u32>,
    #[serde(default)]
    pub quic: bool,
    #[serde(default, alias = "quic-congestion-control")]
    pub quic_congestion_control: Option<String>,

    // Mieru
    #[serde(default, alias = "port-range")]
    pub port_range: Option<String>,
    #[serde(default, alias = "server-ports")]
    pub server_ports: StringOrVec,
    #[serde(default)]
    pub multiplexing: Option<String>,
    #[serde(default)]
    pub mtu: Option<u32>,

    // VLESS / VMess / TUIC
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, alias = "alterId")]
    pub alter_id: Option<u16>,
    #[serde(default)]
    pub global_padding: bool,
    #[serde(default)]
    pub authenticated_length: bool,
    #[serde(default)]
    pub multiplex: Option<MultiplexConfig>,

    // Hysteria2 / TUIC
    #[serde(default)]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub down_mbps: Option<u64>,
    #[serde(default)]
    pub obfs: Option<ObfsConfig>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub heartbeat: Option<String>,

    // TLS / REALITY / Transport (accepts either a structured sing-box transport object
    // or a plain string like `"TCP"`/`"UDP"` for Mieru)
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub transport: Option<TransportField>,

    // SOCKS5 / HTTP outbound options
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, StringOrVec>,

    // AnyTLS options
    #[serde(default)]
    pub idle_session_check_interval: Option<String>,
    #[serde(default)]
    pub idle_session_timeout: Option<String>,
    #[serde(default)]
    pub min_idle_session: Option<usize>,
    #[serde(default)]
    pub padding_scheme: Vec<String>,

    // Common dial fields
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    // Legacy WireGuard / AWG / MASQUE fields when declared under `outbounds` instead of `endpoints`
    #[serde(default, alias = "local_address")]
    pub address: StringOrVec,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default, alias = "preshared_key")]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
    #[serde(default)]
    pub peers: Vec<EndpointPeerConfig>,
    #[serde(default)]
    pub jc: Option<u32>,
    #[serde(default)]
    pub jmin: Option<u32>,
    #[serde(default)]
    pub jmax: Option<u32>,
    #[serde(default)]
    pub s1: Option<u32>,
    #[serde(default)]
    pub s2: Option<u32>,
    #[serde(default)]
    pub s3: Option<u32>,
    #[serde(default)]
    pub s4: Option<u32>,
    #[serde(default)]
    pub h1: Option<UintRangeField>,
    #[serde(default)]
    pub h2: Option<UintRangeField>,
    #[serde(default)]
    pub h3: Option<UintRangeField>,
    #[serde(default)]
    pub h4: Option<UintRangeField>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub content_padding_addition: Option<UintRangeField>,
    #[serde(default)]
    pub random_trailers: bool,
    #[serde(default)]
    pub disable_cookies: bool,
    #[serde(default)]
    pub rekey_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub rekey_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub reject_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub keepalive_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub max_handshake_attempts: Option<UintRangeField>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_v4: Option<String>,
    #[serde(default)]
    pub endpoint_v6: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v4: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v6: Option<String>,
    #[serde(default, alias = "remote_public_key")]
    pub endpoint_pub_key: Option<String>,
    #[serde(default)]
    pub use_http2: bool,
    #[serde(default)]
    pub connect_uri: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub keepalive: Option<String>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    // Selector / URLTest / Fallback
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub tolerance: Option<u16>,
    #[serde(default)]
    pub idle_timeout: Option<String>,

    // Native DPI Desync (`type: "desync"` — sing-box / awgm-box & firc compatible flat fields)
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub split_pos: Option<String>,
    #[serde(default)]
    pub fake_sni: Option<String>,
    #[serde(default)]
    pub fake_sni_pool: Vec<String>,
    #[serde(default)]
    pub fake_host: Option<String>,
    #[serde(default)]
    pub repeats: Option<u32>,
    #[serde(default)]
    pub ttl: Option<u32>,
    #[serde(default)]
    pub fooling: Option<String>,
    #[serde(default)]
    pub autottl: Option<bool>,
    #[serde(default)]
    pub tlsrec_first: Option<bool>,
    #[serde(default)]
    pub udp_mode: Option<String>,
    #[serde(default)]
    pub udp_ttl: Option<u32>,
    #[serde(default)]
    pub udp_repeats: Option<u32>,
    #[serde(default)]
    pub auto_tune: Option<bool>,
    #[serde(default)]
    pub adaptive: Option<DesyncAdaptiveConfig>,
    #[serde(default)]
    pub tlsrec_pos: Option<String>,
    #[serde(default)]
    pub segment_order: Option<String>,
    #[serde(default)]
    pub fake_placement: Option<String>,
    #[serde(default)]
    pub fake_delay: Option<String>,
    #[serde(default)]
    pub fake_tls_random: Option<bool>,
    #[serde(default)]
    pub fake_tls_size: Option<u32>,
    #[serde(default)]
    pub fake_tls_template: Option<String>,
    #[serde(default)]
    pub http_mod: Option<String>,
    #[serde(default)]
    pub hostfake_mode: Option<String>,
    #[serde(default)]
    pub quic_desync: Option<bool>,
    #[serde(default)]
    pub quic_repeats: Option<u32>,
    #[serde(default)]
    pub quic_split_pos: Option<String>,
    #[serde(default)]
    pub quic_order: Option<String>,
    #[serde(default)]
    pub foreign_interface: Option<String>,
    #[serde(default, alias = "fallback_outbound", alias = "fallback")]
    pub desync_fallback: Option<String>,
}

/// Adaptive learning & cache tuning options for `type: "desync"` outbounds
/// (mirrors `awg-manager/internal/singbox/router.DesyncAdaptive`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesyncAdaptiveConfig {
    #[serde(default)]
    pub max_attempts: Option<usize>,
    #[serde(default)]
    pub max_concurrent: Option<usize>,
    #[serde(default)]
    pub max_entries: Option<usize>,
    #[serde(default)]
    pub ttl: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub max_buffer: Option<usize>,
    #[serde(default)]
    pub network_id: Option<String>,
    #[serde(default)]
    pub fallback_while_learning: Option<bool>,
    #[serde(default)]
    pub fallback_target: Option<String>,
    #[serde(default)]
    pub cache_file: Option<String>,
}

impl OutboundConfig {
    /// Converts a legacy `wireguard` / `awg` / `masque` entry in `outbounds` into an `EndpointConfig`.
    pub fn to_endpoint_config(&self) -> EndpointConfig {
        EndpointConfig {
            endpoint_type: self.outbound_type.clone(),
            tag: self.tag.clone(),
            address: self.address.clone(),
            mtu: self.mtu,
            routing_mark: self.routing_mark,
            bind_interface: self.bind_interface.clone(),
            detour: self.detour.clone(),
            connect_timeout: self.connect_timeout.clone(),
            tcp_fast_open: self.tcp_fast_open,
            domain_resolver: self.domain_resolver.clone(),
            system: None,
            private_key: self.private_key.clone(),
            listen_port: self.listen_port,
            peers: self.peers.clone(),
            server: self.server.clone(),
            server_port: self.server_port,
            peer_public_key: self.peer_public_key.clone(),
            pre_shared_key: self.pre_shared_key.clone(),
            reserved: self.reserved,
            jc: self.jc,
            jmin: self.jmin,
            jmax: self.jmax,
            s1: self.s1,
            s2: self.s2,
            s3: self.s3,
            s4: self.s4,
            h1: self.h1,
            h2: self.h2,
            h3: self.h3,
            h4: self.h4,
            i1: self.i1.clone(),
            i2: self.i2.clone(),
            i3: self.i3.clone(),
            i4: self.i4.clone(),
            i5: self.i5.clone(),
            header_protection_key: self.header_protection_key.clone(),
            content_padding_addition: self.content_padding_addition,
            random_trailers: self.random_trailers,
            disable_cookies: self.disable_cookies,
            rekey_after_time: self.rekey_after_time,
            rekey_timeout: self.rekey_timeout,
            reject_after_time: self.reject_after_time,
            keepalive_timeout: self.keepalive_timeout,
            max_handshake_attempts: self.max_handshake_attempts,
            endpoint: self.endpoint.clone(),
            endpoint_v4: self.endpoint_v4.clone(),
            endpoint_v6: self.endpoint_v6.clone(),
            endpoint_h2_v4: self.endpoint_h2_v4.clone(),
            endpoint_h2_v6: self.endpoint_h2_v6.clone(),
            endpoint_pub_key: self.endpoint_pub_key.clone(),
            transport: self
                .transport
                .as_ref()
                .and_then(|t| t.as_name())
                .map(str::to_string),
            use_http2: self.use_http2,
            connect_uri: self.connect_uri.clone(),
            protocol: self.protocol.clone(),
            sni: self.sni.clone(),
            tls: self.tls.clone(),
            ipv4: self.ipv4.clone(),
            ipv6: self.ipv6.clone(),
            keepalive: self.keepalive.clone(),
            initial_packet_size: self.initial_packet_size,
            extra_headers: self.extra_headers.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
        }
    }
}

/// WireGuard / AmneziaWG peer entry inside `endpoints[].peers` (sing-box 1.11+ & RouteBox `16-awg3.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointPeerConfig {
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub public_key: String,
    #[serde(default, alias = "pre_shared_key")]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub allowed_ips: StringOrVec,
    #[serde(default, alias = "persistent_keepalive")]
    pub persistent_keepalive_interval: Option<UintRangeField>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
}

/// Top-level `sing-box` 1.11+ / `awg-manager` (`16-awg3.json`) endpoint configuration supporting
/// `"type": "wireguard"`, `"type": "awg"` (1.0 / 1.5 / 2.0 / 3.0 / 3.1), and `"type": "masque"` (H3 / H2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointConfig {
    #[serde(rename = "type")]
    pub endpoint_type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default, alias = "local_address")]
    pub address: StringOrVec,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub connect_timeout: Option<String>,
    #[serde(default)]
    pub tcp_fast_open: bool,
    #[serde(default)]
    pub domain_resolver: Option<DomainResolverField>,
    #[serde(default, alias = "useIntegratedTun")]
    pub system: Option<bool>,

    // WireGuard / AmneziaWG 1.0–3.1
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub peers: Vec<EndpointPeerConfig>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, alias = "port")]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    #[serde(default, alias = "preshared_key")]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub reserved: Option<ReservedField>,
    #[serde(default)]
    pub jc: Option<u32>,
    #[serde(default)]
    pub jmin: Option<u32>,
    #[serde(default)]
    pub jmax: Option<u32>,
    #[serde(default)]
    pub s1: Option<u32>,
    #[serde(default)]
    pub s2: Option<u32>,
    #[serde(default)]
    pub s3: Option<u32>,
    #[serde(default)]
    pub s4: Option<u32>,
    #[serde(default)]
    pub h1: Option<UintRangeField>,
    #[serde(default)]
    pub h2: Option<UintRangeField>,
    #[serde(default)]
    pub h3: Option<UintRangeField>,
    #[serde(default)]
    pub h4: Option<UintRangeField>,
    #[serde(default)]
    pub i1: Option<String>,
    #[serde(default)]
    pub i2: Option<String>,
    #[serde(default)]
    pub i3: Option<String>,
    #[serde(default)]
    pub i4: Option<String>,
    #[serde(default)]
    pub i5: Option<String>,
    #[serde(default)]
    pub header_protection_key: Option<String>,
    #[serde(default)]
    pub content_padding_addition: Option<UintRangeField>,
    #[serde(default)]
    pub random_trailers: bool,
    #[serde(default)]
    pub disable_cookies: bool,
    #[serde(default)]
    pub rekey_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub rekey_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub reject_after_time: Option<UintRangeField>,
    #[serde(default)]
    pub keepalive_timeout: Option<UintRangeField>,
    #[serde(default)]
    pub max_handshake_attempts: Option<UintRangeField>,

    // MASQUE (Cloudflare WARP / usque & RFC 9484 CONNECT-IP over H3/QUIC or H2/TCP)
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub endpoint_v4: Option<String>,
    #[serde(default)]
    pub endpoint_v6: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v4: Option<String>,
    #[serde(default)]
    pub endpoint_h2_v6: Option<String>,
    #[serde(default, alias = "remote_public_key")]
    pub endpoint_pub_key: Option<String>,
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub use_http2: bool,
    #[serde(default)]
    pub connect_uri: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    #[serde(default)]
    pub keepalive: Option<String>,
    #[serde(default)]
    pub initial_packet_size: Option<u16>,
    #[serde(default, alias = "extra-headers")]
    pub extra_headers: HashMap<String, String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl EndpointConfig {
    /// Returns true when a MASQUE endpoint is configured to use HTTP/2 over TCP+TLS.
    pub fn masque_uses_h2(&self) -> bool {
        if self.use_http2 {
            return true;
        }
        self.transport
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| t.eq_ignore_ascii_case("h2") || t.eq_ignore_ascii_case("http2"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObfsConfig {
    #[serde(rename = "type")]
    pub obfs_type: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub disable_sni: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub alpn: StringOrVec,
    #[serde(default)]
    pub certificate: StringOrVec,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub fragment: bool,
    #[serde(default)]
    pub record_fragment: bool,
    #[serde(default)]
    pub utls: Option<UtlsConfig>,
    #[serde(default)]
    pub ech: Option<EchConfig>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pq_signature_schemes_enabled: bool,
    #[serde(default)]
    pub dynamic_record_sizing_disabled: bool,
    #[serde(default)]
    pub config: StringOrVec,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub query_server_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UtlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_utls_fp")]
    pub fingerprint: String,
}

fn default_utls_fp() -> String {
    "chrome".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TransportField {
    Name(String),
    Config(Box<TransportConfig>),
}

impl TransportField {
    pub fn as_config(&self) -> Option<&TransportConfig> {
        match self {
            TransportField::Config(c) => Some(c.as_ref()),
            TransportField::Name(_) => None,
        }
    }

    pub fn as_name(&self) -> Option<&str> {
        match self {
            TransportField::Name(s) => Some(s.as_str()),
            TransportField::Config(_) => None,
        }
    }
}

/// Parses a Mieru port range (`"start-end"` or `"start:end"`), validating `1 <= start <= end <= 65535`.
pub fn parse_port_range(range: &str) -> Result<(u16, u16)> {
    let trimmed = range.trim();
    let Some((s, e)) = trimmed.split_once('-').or_else(|| trimmed.split_once(':')) else {
        bail!("invalid port_range '{range}' (expected 'start-end')");
    };
    let start: u16 = s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid start port in port_range '{range}'"))?;
    let end: u16 = e
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid end port in port_range '{range}'"))?;
    if start == 0 || start > end {
        bail!("invalid port_range '{range}' (requires 1 <= start <= end <= 65535)");
    }
    Ok((start, end))
}

/// Parses a single Mieru `server_ports` item: either a single port (`"10071"`) or a range
/// (`"10072-10074"` / `"10072:10074"`), validating `1 <= start <= end <= 65535`.
pub fn parse_port_spec_item(raw: &str) -> Result<(u16, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty server_ports entry");
    }
    if trimmed.contains('-') || trimmed.contains(':') {
        return parse_port_range(trimmed);
    }
    let port: u16 = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port '{raw}' in server_ports"))?;
    if port == 0 {
        bail!("invalid port '0' in server_ports");
    }
    Ok((port, port))
}

/// Validates HTTP/2 & HTTP/3 custom headers (`extra_headers`): checks RFC 7230 token names,
/// visible ASCII/HTAB values, and rejects forbidden H2/H3 connection-specific or `host` headers.
pub fn validate_http_extra_headers(headers: &HashMap<String, String>) -> Result<()> {
    const FORBIDDEN: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "host",
        "padding",
        "padding-type-request",
        "proxy-authorization",
    ];
    for (raw_k, raw_v) in headers {
        // RFC 7230 OWS trimming (SP / HTAB only, so leading/trailing CR/LF are rejected)
        let k = raw_k.trim_matches(|c| c == ' ' || c == '\t');
        if k.is_empty()
            || !k.bytes().all(|b| {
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
        {
            bail!("invalid HTTP extra header name '{raw_k}'");
        }
        let lower = k.to_ascii_lowercase();
        if FORBIDDEN.contains(&lower.as_str()) {
            bail!("forbidden HTTP/2/3 extra header '{k}'");
        }
        let v = raw_v.trim_matches(|c| c == ' ' || c == '\t');
        if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
            bail!("invalid HTTP extra header value for '{k}'");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportConfig {
    #[serde(rename = "type")]
    pub transport_type: String,
    #[serde(default)]
    pub host: StringOrVec,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, StringOrVec>,
    #[serde(default)]
    pub extra: Option<serde_json::Value>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub max_early_data: Option<usize>,
    #[serde(default)]
    pub early_data_header_name: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DomainResolverObj {
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
}

/// Accepts both legacy string tag (`"dns-local"`) and sing-box 1.12 object
/// (`{"server": "dns-awg-awg20", "strategy": "prefer_ipv4"}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DomainResolverField {
    Tag(String),
    Object(DomainResolverObj),
}

impl DomainResolverField {
    pub fn server(&self) -> Option<&str> {
        match self {
            Self::Tag(s) => {
                let t = s.trim();
                (!t.is_empty()).then_some(t)
            }
            Self::Object(o) => o.server.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        }
    }

    pub fn strategy(&self) -> Option<&str> {
        match self {
            Self::Tag(_) => None,
            Self::Object(o) => o
                .strategy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    #[serde(default)]
    pub rule_set: Vec<RuleSetConfig>,
    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,
    #[serde(default)]
    pub auto_detect_interface: bool,
    #[serde(default)]
    pub default_mark: Option<u32>,
    #[serde(default)]
    pub default_interface: Option<String>,
    #[serde(default)]
    pub default_domain_resolver: Option<DomainResolverField>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRuleConfig {
    #[serde(default, rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    #[serde(default)]
    pub inbound: StringOrVec,
    #[serde(default)]
    pub network: StringOrVec,
    #[serde(default)]
    pub protocol: StringOrVec,
    #[serde(default)]
    pub domain: StringOrVec,
    #[serde(default)]
    pub domain_suffix: StringOrVec,
    #[serde(default)]
    pub domain_keyword: StringOrVec,
    #[serde(default)]
    pub domain_regex: StringOrVec,
    #[serde(default)]
    pub ip_cidr: StringOrVec,
    #[serde(default)]
    pub source_ip_cidr: StringOrVec,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default)]
    pub ip_version: Option<u8>,
    #[serde(default)]
    pub port: PortOrVec,
    #[serde(default)]
    pub port_range: StringOrVec,
    #[serde(default)]
    pub rule_set: StringOrVec,
    #[serde(default)]
    pub invert: bool,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub udp_timeout: Option<String>,
    #[serde(default)]
    pub sniffer: StringOrVec,
    #[serde(default)]
    pub override_destination: Option<bool>,
    #[serde(flatten, default)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub source_type: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub download_detour: Option<String>,
    #[serde(default)]
    pub update_interval: Option<String>,
    #[serde(default)]
    pub rules: Vec<InlineRuleSetEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InlineRuleSetEntry {
    #[serde(default)]
    pub domain: StringOrVec,
    #[serde(default)]
    pub domain_suffix: StringOrVec,
    #[serde(default)]
    pub domain_keyword: StringOrVec,
    #[serde(default)]
    pub domain_regex: StringOrVec,
    #[serde(default)]
    pub ip_cidr: StringOrVec,
    #[serde(default)]
    pub port: PortOrVec,
    #[serde(default)]
    pub port_range: StringOrVec,
    #[serde(default)]
    pub invert: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub clash_api: Option<ClashApiConfig>,
    #[serde(default)]
    pub cache_file: Option<CacheFileConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheFileConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub store_fakeip: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashApiConfig {
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub default_mode: Option<String>,
}

/// Multi-TUN runtime configuration for Mode 2 (`awgm-core tun-mux`), replacing multiple
/// per-channel `tunvless` daemons with one shared Rust process compatible with `fircd`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunMuxConfig {
    #[serde(default)]
    pub firc_events: bool,
    #[serde(default)]
    pub channels: Vec<TunChannelConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunChannelConfig {
    pub name: String,
    pub interface_name: String,
    #[serde(default)]
    pub address: StringOrVec,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u32,
    #[serde(default)]
    pub outbound: String,
    #[serde(default)]
    pub routing_mark: Option<u32>,
}

fn default_tun_mtu() -> u32 {
    1400
}

/// Helper: validates a 32-byte WireGuard / AmneziaWG key (base64 or 64-char hex).
pub fn validate_wg_key_str(raw: &str, label: &str) -> Result<()> {
    let t = raw.trim();
    if t.is_empty() {
        bail!("{label} must not be empty");
    }
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .map_err(|_| anyhow::anyhow!("{label} must be a 32-byte base64 or 64-char hex key"))?;
    if decoded.len() != 32 {
        bail!("{label} must decode to 32 bytes (got {})", decoded.len());
    }
    Ok(())
}

/// Validates an IP address or CIDR string (`"10.10.0.2"` or `"10.10.0.2/32"` or `"fd01::2/128"`).
pub fn parse_ip_or_cidr(raw: &str) -> Result<(IpAddr, u8)> {
    let s = raw.trim();
    if let Some((ip_s, pfx_s)) = s.split_once('/') {
        let ip: IpAddr = ip_s
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP address in CIDR '{raw}'"))?;
        let pfx: u8 = pfx_s
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid prefix length in CIDR '{raw}'"))?;
        let max_pfx = if ip.is_ipv4() { 32 } else { 128 };
        if pfx > max_pfx {
            bail!("CIDR prefix /{pfx} exceeds /{max_pfx} in '{raw}'");
        }
        Ok((ip, pfx))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IP address '{raw}'"))?;
        let pfx = if ip.is_ipv4() { 32 } else { 128 };
        Ok((ip, pfx))
    }
}

/// Splits `"host:port"`, `"[ipv6]:port"`, or `"host"` (with fallback default port) into `(host, port)`.
pub fn split_host_port_default(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty host/endpoint");
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let Some((ip6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in '{raw}'");
        };
        ip6.parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 address in '{raw}'"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("invalid port in '{raw}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid endpoint '{raw}'");
        };
        if port == 0 {
            bail!("port cannot be 0 in '{raw}'");
        }
        return Ok((ip6.to_string(), port));
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        if default_port == 0 {
            bail!("missing port for IPv6 endpoint '{raw}'");
        }
        return Ok((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') {
            bail!("unbracketed IPv6 or malformed host:port '{raw}'");
        }
        let port: u16 = p
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in '{raw}'"))?;
        if h.trim().is_empty() || port == 0 {
            bail!("invalid host:port '{raw}'");
        }
        return Ok((h.trim().to_string(), port));
    }
    if default_port == 0 {
        bail!("missing port for endpoint '{raw}'");
    }
    Ok((s.to_string(), default_port))
}

/// Validates an AmneziaWG 1.5–3.1 CPS (`I1..I5`) template string:
/// supports `<b>`, `<r>`, `<rc>`, `<rd>`, `<t>`, `<c>`, `<wt>`, `<d>`, `<ds>`, `<dz>`.
pub fn validate_awg_cps_spec(spec: &str) -> Result<()> {
    let mut rem = spec;
    while let Some(start) = rem.find('<') {
        let after = &rem[start + 1..];
        let Some(end) = after.find('>') else {
            bail!("AWG CPS template missing closing '>'");
        };
        let tag = after[..end].trim();
        let mut parts = tag.split_whitespace();
        let Some(key) = parts.next() else {
            bail!("AWG CPS template contains empty tag '<>'");
        };
        let val = parts.next().unwrap_or("");
        if parts.next().is_some() {
            bail!("AWG CPS tag '<{tag}>' has unexpected extra arguments");
        }
        match key {
            "b" => {
                let hex_str = val
                    .strip_prefix("0x")
                    .or_else(|| val.strip_prefix("0X"))
                    .unwrap_or(val);
                if hex_str.is_empty()
                    || !hex_str.len().is_multiple_of(2)
                    || !hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    bail!("AWG CPS <b {val}> requires non-empty even hex bytes");
                }
            }
            "r" | "rc" | "rd" | "dz" => {
                let n: usize = val.parse().map_err(|_| {
                    anyhow::anyhow!("AWG CPS <{key} {val}> requires integer length")
                })?;
                if n > 1450 {
                    bail!("AWG CPS <{key} {n}> length exceeds 1450 bytes");
                }
            }
            "wt" => {
                let ms: u64 = val.parse().map_err(|_| {
                    anyhow::anyhow!("AWG CPS <wt {val}> requires integer milliseconds")
                })?;
                if ms > 30_000 {
                    bail!("AWG CPS <wt {ms}> delay exceeds 30000 ms");
                }
            }
            "t" | "c" | "d" | "ds" => {
                if !val.is_empty() {
                    bail!("AWG CPS <{key}> does not take an argument");
                }
            }
            other => bail!("unsupported AWG CPS tag '<{other}>'"),
        }
        rem = &after[end + 1..];
    }
    Ok(())
}

/// Validates a `wireguard`, `awg` (1.0–3.1), or `masque` endpoint configuration.
pub fn validate_endpoint_config(ep: &EndpointConfig) -> Result<()> {
    if ep.tag.is_empty() {
        bail!("endpoint of type '{}' has empty tag", ep.endpoint_type);
    }
    match ep.endpoint_type.as_str() {
        "wireguard" | "awg" => {
            let pk = ep.private_key.as_deref().ok_or_else(|| {
                anyhow::anyhow!("{} '{}' missing private_key", ep.endpoint_type, ep.tag)
            })?;
            validate_wg_key_str(
                pk,
                &format!("{} '{}' private_key", ep.endpoint_type, ep.tag),
            )?;

            if ep.address.0.is_empty() {
                bail!(
                    "{} '{}' requires at least one local address",
                    ep.endpoint_type,
                    ep.tag
                );
            }
            for a in &ep.address.0 {
                parse_ip_or_cidr(a).map_err(|e| {
                    anyhow::anyhow!(
                        "{} '{}' invalid address '{}': {e}",
                        ep.endpoint_type,
                        ep.tag,
                        a
                    )
                })?;
            }

            if ep.peers.is_empty() {
                // Legacy flat WireGuard peer fields
                let host = ep
                    .server
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let port = ep.server_port.unwrap_or(0);
                let peer_pk = ep.peer_public_key.as_deref().unwrap_or("");
                if host.is_none() || port == 0 || peer_pk.is_empty() {
                    bail!(
                        "{} '{}' requires peers list or legacy server/server_port/peer_public_key",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
                validate_wg_key_str(
                    peer_pk,
                    &format!("{} '{}' peer_public_key", ep.endpoint_type, ep.tag),
                )?;
                if let Some(psk) = ep
                    .pre_shared_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    validate_wg_key_str(
                        psk,
                        &format!("{} '{}' pre_shared_key", ep.endpoint_type, ep.tag),
                    )?;
                }
            } else {
                for (idx, p) in ep.peers.iter().enumerate() {
                    validate_wg_key_str(
                        &p.public_key,
                        &format!("{} '{}' peers[{idx}].public_key", ep.endpoint_type, ep.tag),
                    )?;
                    if let Some(psk) = p
                        .preshared_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        validate_wg_key_str(
                            psk,
                            &format!(
                                "{} '{}' peers[{idx}].preshared_key",
                                ep.endpoint_type, ep.tag
                            ),
                        )?;
                    }
                    let has_addr_port = p
                        .address
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                        && p.port.unwrap_or(0) != 0;
                    let has_ep = p
                        .endpoint
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty());
                    if !has_addr_port && !has_ep {
                        bail!(
                            "{} '{}' peers[{idx}] requires address+port or endpoint",
                            ep.endpoint_type,
                            ep.tag
                        );
                    }
                    if has_ep
                        && !has_addr_port
                        && let Some(raw_ep) = p.endpoint.as_deref()
                    {
                        split_host_port_default(raw_ep, p.port.unwrap_or(0)).map_err(|e| {
                            anyhow::anyhow!(
                                "{} '{}' peers[{idx}] invalid endpoint: {e}",
                                ep.endpoint_type,
                                ep.tag
                            )
                        })?;
                    }
                    for cidr in &p.allowed_ips.0 {
                        parse_ip_or_cidr(cidr).map_err(|e| {
                            anyhow::anyhow!(
                                "{} '{}' peers[{idx}] invalid allowed_ips '{}': {e}",
                                ep.endpoint_type,
                                ep.tag,
                                cidr
                            )
                        })?;
                    }
                    if let Some(ka) = p.persistent_keepalive_interval
                        && ka.max > u16::MAX as u32
                    {
                        bail!(
                            "{} '{}' peers[{idx}].persistent_keepalive_interval exceeds 65535",
                            ep.endpoint_type,
                            ep.tag
                        );
                    }
                }
            }

            // AWG 1.0–3.1 obfuscation parameter validation
            let s1 = ep.s1.unwrap_or(0);
            let s2 = ep.s2.unwrap_or(0);
            let s3 = ep.s3.unwrap_or(0);
            let s4 = ep.s4.unwrap_or(0);
            for (name, val) in [("s1", s1), ("s2", s2), ("s3", s3), ("s4", s4)] {
                if val > 1280 {
                    bail!(
                        "{} '{}' {name}={val} exceeds 1280 bytes",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            if let Some(hpk) = ep
                .header_protection_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_wg_key_str(
                    hpk,
                    &format!("{} '{}' header_protection_key", ep.endpoint_type, ep.tag),
                )?;
                if s1 < 12 || s2 < 12 || s3 < 12 || s4 < 12 {
                    bail!(
                        "{} '{}': header_protection_key requires s1..s4 >= 12 (got s1={s1}, s2={s2}, s3={s3}, s4={s4})",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            let h1 = ep
                .h1
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(1));
            let h2 = ep
                .h2
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(2));
            let h3 = ep
                .h3
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(3));
            let h4 = ep
                .h4
                .filter(|r| !r.is_zero())
                .unwrap_or(UintRangeField::single(4));
            let hs = [("h1", h1), ("h2", h2), ("h3", h3), ("h4", h4)];
            for (name, r) in hs {
                if r.min == 0 {
                    bail!(
                        "{} '{}' {name} range cannot include 0",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
            }
            for i in 0..hs.len() {
                for j in (i + 1)..hs.len() {
                    if hs[i].1.overlaps(hs[j].1) {
                        bail!(
                            "{} '{}' {} and {} ranges overlap",
                            ep.endpoint_type,
                            ep.tag,
                            hs[i].0,
                            hs[j].0
                        );
                    }
                }
            }
            if let Some(jc) = ep.jc {
                if jc > 128 {
                    bail!(
                        "{} '{}' jc={jc} exceeds maximum allowed 128",
                        ep.endpoint_type,
                        ep.tag
                    );
                }
                if jc > 0 {
                    let jmin = ep.jmin.unwrap_or(0);
                    let jmax = ep.jmax.unwrap_or(0);
                    if jmin > jmax || jmax > 1450 {
                        bail!(
                            "{} '{}' invalid junk sizes jmin={jmin} jmax={jmax} (require jmin <= jmax <= 1450)",
                            ep.endpoint_type,
                            ep.tag
                        );
                    }
                }
            }
            for (name, spec_opt) in [
                ("i1", ep.i1.as_deref()),
                ("i2", ep.i2.as_deref()),
                ("i3", ep.i3.as_deref()),
                ("i4", ep.i4.as_deref()),
                ("i5", ep.i5.as_deref()),
            ] {
                if let Some(spec) = spec_opt.map(str::trim).filter(|s| !s.is_empty()) {
                    validate_awg_cps_spec(spec).map_err(|e| {
                        anyhow::anyhow!("{} '{}' invalid {name}: {e}", ep.endpoint_type, ep.tag)
                    })?;
                }
            }
            for (name, r_opt) in [
                ("content_padding_addition", ep.content_padding_addition),
                ("rekey_after_time", ep.rekey_after_time),
                ("rekey_timeout", ep.rekey_timeout),
                ("reject_after_time", ep.reject_after_time),
                ("keepalive_timeout", ep.keepalive_timeout),
                ("max_handshake_attempts", ep.max_handshake_attempts),
            ] {
                if let Some(r) = r_opt
                    && r.max > u16::MAX as u32
                {
                    bail!(
                        "{} '{}' {name} max ({}) exceeds 65535",
                        ep.endpoint_type,
                        ep.tag,
                        r.max
                    );
                }
            }
        }
        "masque" => {
            if let Some(tr) = ep
                .transport
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ok = tr.eq_ignore_ascii_case("h3")
                    || tr.eq_ignore_ascii_case("quic")
                    || tr.eq_ignore_ascii_case("http3")
                    || tr.eq_ignore_ascii_case("h2")
                    || tr.eq_ignore_ascii_case("http2");
                if !ok {
                    bail!(
                        "masque '{}' unsupported transport '{}' (expected h3/quic or h2/http2)",
                        ep.tag,
                        tr
                    );
                }
            }
            let h2 = ep.masque_uses_h2();
            let has_host = ep
                .server
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
                || ep
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || (h2
                    && (ep
                        .endpoint_h2_v4
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty())
                        || ep
                            .endpoint_h2_v6
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty())))
                || ep
                    .endpoint_v4
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || ep
                    .endpoint_v6
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
            if !has_host {
                bail!(
                    "masque '{}' missing server / endpoint / endpoint_v4",
                    ep.tag
                );
            }
            if let Some(raw_ep) = ep
                .endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                split_host_port_default(raw_ep, ep.server_port.unwrap_or(443))
                    .map_err(|e| anyhow::anyhow!("masque '{}' invalid endpoint: {e}", ep.tag))?;
            }
            for a in &ep.address.0 {
                parse_ip_or_cidr(a).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid address '{}': {e}", ep.tag, a)
                })?;
            }
            if let Some(v4) = ep.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (ip, _) = parse_ip_or_cidr(v4).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid ipv4 '{}': {e}", ep.tag, v4)
                })?;
                if !ip.is_ipv4() {
                    bail!("masque '{}' ipv4 '{}' is not IPv4", ep.tag, v4);
                }
            }
            if let Some(v6) = ep.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (ip, _) = parse_ip_or_cidr(v6).map_err(|e| {
                    anyhow::anyhow!("masque '{}' invalid ipv6 '{}': {e}", ep.tag, v6)
                })?;
                if !ip.is_ipv6() {
                    bail!("masque '{}' ipv6 '{}' is not IPv6", ep.tag, v6);
                }
            }
            validate_http_extra_headers(&ep.extra_headers)
                .map_err(|e| anyhow::anyhow!("masque '{}': {e}", ep.tag))?;
        }
        other => bail!("unsupported endpoint type '{}' (tag '{}')", other, ep.tag),
    }
    Ok(())
}

impl Config {
    pub fn from_json_str(s: &str) -> Result<Self> {
        let cfg: Config = serde_json::from_str(s)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut outbound_tags = HashSet::new();
        for ob in &self.outbounds {
            if ob.tag.is_empty() {
                bail!("outbound of type '{}' has empty tag", ob.outbound_type);
            }
            if !outbound_tags.insert(ob.tag.as_str()) {
                bail!("duplicate outbound tag '{}'", ob.tag);
            }
            match ob.outbound_type.as_str() {
                "direct" | "block" | "dns" => {}
                "shadowsocks" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("shadowsocks outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("shadowsocks outbound '{}' missing server_port", ob.tag);
                    }
                    if ob.method.as_deref().unwrap_or("").is_empty() {
                        bail!("shadowsocks outbound '{}' missing method", ob.tag);
                    }
                    if ob.password.is_none() {
                        bail!("shadowsocks outbound '{}' missing password", ob.tag);
                    }
                }
                "vless" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("vless outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("vless outbound '{}' missing server_port", ob.tag);
                    }
                    let u = ob.uuid.as_deref().unwrap_or("");
                    if uuid::Uuid::parse_str(u).is_err() {
                        bail!("vless outbound '{}' has invalid uuid '{}'", ob.tag, u);
                    }
                    if let Some(tf) = &ob.transport
                        && tf.as_config().is_none()
                    {
                        bail!(
                            "vless outbound '{}' transport must be a transport object",
                            ob.tag
                        );
                    }
                    if ob.multiplex.as_ref().is_some_and(|m| m.enabled)
                        && ob
                            .flow
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|f| !f.is_empty())
                    {
                        bail!(
                            "vless outbound '{}' cannot combine flow with multiplex",
                            ob.tag
                        );
                    }
                    if let Some(pe) = ob
                        .packet_encoding
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && !pe.eq_ignore_ascii_case("xudp")
                    {
                        bail!(
                            "vless outbound '{}' unsupported packet_encoding '{}' (expected xudp)",
                            ob.tag,
                            pe
                        );
                    }
                }
                "vmess" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("vmess outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("vmess outbound '{}' missing server_port", ob.tag);
                    }
                    let u = ob.uuid.as_deref().unwrap_or("");
                    if uuid::Uuid::parse_str(u).is_err() {
                        bail!("vmess outbound '{}' has invalid uuid '{}'", ob.tag, u);
                    }
                    if ob.alter_id.unwrap_or(0) != 0 {
                        bail!(
                            "vmess outbound '{}' legacy alter_id != 0 is deprecated/insecure; use AEAD (alter_id = 0)",
                            ob.tag
                        );
                    }
                    if let Some(sec) = ob
                        .security
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match sec.to_ascii_lowercase().as_str() {
                            "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" => {}
                            other => bail!(
                                "vmess outbound '{}' unsupported security '{}'",
                                ob.tag,
                                other
                            ),
                        }
                    }
                    if let Some(pe) = ob
                        .packet_encoding
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        match pe.to_ascii_lowercase().as_str() {
                            "xudp" | "packetaddr" => {}
                            other => bail!(
                                "vmess outbound '{}' unsupported packet_encoding '{}' (expected xudp or packetaddr)",
                                ob.tag,
                                other
                            ),
                        }
                    }
                    if let Some(tf) = &ob.transport
                        && tf.as_config().is_none()
                    {
                        bail!(
                            "vmess outbound '{}' transport must be a transport object",
                            ob.tag
                        );
                    }
                }
                "hysteria2" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("hysteria2 outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("hysteria2 outbound '{}' missing server_port", ob.tag);
                    }
                }
                "tuic" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("tuic outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("tuic outbound '{}' missing server_port", ob.tag);
                    }
                    let u = ob.uuid.as_deref().unwrap_or("");
                    if uuid::Uuid::parse_str(u).is_err() {
                        bail!("tuic outbound '{}' has invalid uuid '{}'", ob.tag, u);
                    }
                }
                "naive" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("naive outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("naive outbound '{}' missing server_port", ob.tag);
                    }
                    validate_http_extra_headers(&ob.extra_headers)
                        .map_err(|e| anyhow::anyhow!("naive outbound '{}': {e}", ob.tag))?;
                }
                "mieru" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("mieru outbound '{}' missing server", ob.tag);
                    }
                    let has_port = ob.server_port.unwrap_or(0) != 0;
                    let range_opt = ob
                        .port_range
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let has_server_ports = !ob.server_ports.0.is_empty();
                    if !has_port && range_opt.is_none() && !has_server_ports {
                        bail!(
                            "mieru outbound '{}' requires server_port/port, port_range, or server_ports",
                            ob.tag
                        );
                    }
                    if range_opt.is_some() && (has_port || has_server_ports) {
                        bail!(
                            "mieru outbound '{}' cannot combine port_range with server_port or server_ports",
                            ob.tag
                        );
                    }
                    if let Some(range) = range_opt {
                        parse_port_range(range)
                            .map_err(|e| anyhow::anyhow!("mieru outbound '{}': {e}", ob.tag))?;
                    }
                    for spec in &ob.server_ports.0 {
                        parse_port_spec_item(spec)
                            .map_err(|e| anyhow::anyhow!("mieru outbound '{}': {e}", ob.tag))?;
                    }
                    let user = ob.username.as_deref().unwrap_or("");
                    if user.is_empty() {
                        bail!("mieru outbound '{}' missing username", ob.tag);
                    }
                    if user.len() > 64 {
                        bail!(
                            "mieru outbound '{}' username exceeds 64 bytes ({})",
                            ob.tag,
                            user.len()
                        );
                    }
                    if ob.password.as_deref().unwrap_or("").is_empty() {
                        bail!("mieru outbound '{}' missing password", ob.tag);
                    }
                    if let Some(tf) = &ob.transport {
                        let tname = tf.as_name().ok_or_else(|| {
                            anyhow::anyhow!(
                                "mieru outbound '{}' transport must be \"TCP\" or \"UDP\"",
                                ob.tag
                            )
                        })?;
                        if !tname.eq_ignore_ascii_case("TCP") && !tname.eq_ignore_ascii_case("UDP")
                        {
                            bail!(
                                "mieru outbound '{}' unsupported transport '{}' (expected TCP or UDP)",
                                ob.tag,
                                tname
                            );
                        }
                    }
                }
                "trojan" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("trojan outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("trojan outbound '{}' missing server_port", ob.tag);
                    }
                    if ob.password.as_deref().unwrap_or("").is_empty() {
                        bail!("trojan outbound '{}' missing password", ob.tag);
                    }
                    if let Some(tf) = &ob.transport
                        && tf.as_config().is_none()
                    {
                        bail!(
                            "trojan outbound '{}' transport must be a transport object",
                            ob.tag
                        );
                    }
                }
                "anytls" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("anytls outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("anytls outbound '{}' missing server_port", ob.tag);
                    }
                    if ob.password.as_deref().unwrap_or("").is_empty() {
                        bail!("anytls outbound '{}' missing password", ob.tag);
                    }
                }
                "socks" | "socks5" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("socks outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("socks outbound '{}' missing server_port", ob.tag);
                    }
                    if let Some(ver) = ob
                        .version
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && ver != "5"
                    {
                        bail!(
                            "socks outbound '{}' unsupported SOCKS version '{}' (only version '5' is supported)",
                            ob.tag,
                            ver
                        );
                    }
                }
                "http" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("http outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("http outbound '{}' missing server_port", ob.tag);
                    }
                }
                "trusttunnel" => {
                    if ob.quic {
                        bail!(
                            "trusttunnel outbound '{}' does not support quic=true (HTTP/2 only)",
                            ob.tag
                        );
                    }
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("trusttunnel outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("trusttunnel outbound '{}' missing server_port", ob.tag);
                    }
                    if ob.username.as_deref().unwrap_or("").is_empty()
                        || ob.password.as_deref().unwrap_or("").is_empty()
                    {
                        bail!(
                            "trusttunnel outbound '{}' missing username or password",
                            ob.tag
                        );
                    }
                }
                "finiteproto" => {
                    if ob.server.as_deref().unwrap_or("").is_empty() {
                        bail!("finiteproto outbound '{}' missing server", ob.tag);
                    }
                    if ob.server_port.unwrap_or(0) == 0 {
                        bail!("finiteproto outbound '{}' missing server_port", ob.tag);
                    }
                    let cid = ob
                        .client_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            ob.username
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or("");
                    let sec = ob
                        .secret
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            ob.password
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or("");
                    validate_finiteproto_v2_fields(&ob.tag, cid, sec, ob.method.as_deref())?;
                }
                "selector" | "urltest" | "fallback" => {
                    if ob.outbounds.is_empty() {
                        bail!(
                            "{} outbound '{}' has empty member list",
                            ob.outbound_type,
                            ob.tag
                        );
                    }
                }
                "wireguard" | "awg" | "masque" => {
                    if ob.outbound_type == "masque"
                        && let Some(tf) = &ob.transport
                        && tf.as_name().is_none()
                    {
                        bail!(
                            "masque outbound '{}' transport must be a string ('h3' or 'h2')",
                            ob.tag
                        );
                    }
                    validate_endpoint_config(&ob.to_endpoint_config())?;
                }
                "desync" => {
                    if let Some(ttl) = ob.ttl
                        && !(1..=255).contains(&ttl)
                    {
                        bail!(
                            "desync outbound '{}': ttl and udp_ttl must be 1..255 (got ttl={ttl})",
                            ob.tag
                        );
                    }
                    if let Some(udp_ttl) = ob.udp_ttl
                        && !(1..=255).contains(&udp_ttl)
                    {
                        bail!(
                            "desync outbound '{}': ttl and udp_ttl must be 1..255 (got udp_ttl={udp_ttl})",
                            ob.tag
                        );
                    }
                    if let Some(r) = ob.repeats
                        && r > 16
                    {
                        bail!(
                            "desync outbound '{}': repeats must be 0..=16 (got {r})",
                            ob.tag
                        );
                    }
                    if let Some(r) = ob.udp_repeats
                        && r > 16
                    {
                        bail!(
                            "desync outbound '{}': udp_repeats must be 0..=16 (got {r})",
                            ob.tag
                        );
                    }
                    if let Some(r) = ob.quic_repeats
                        && r > 16
                    {
                        bail!(
                            "desync outbound '{}': quic_repeats must be 0..=16 (got {r})",
                            ob.tag
                        );
                    }
                    if let Some(ad) = &ob.adaptive {
                        if ad.max_buffer == Some(0) {
                            bail!(
                                "desync outbound '{}': adaptive.max_buffer must be > 0",
                                ob.tag
                            );
                        }
                        if let Some(ma) = ad.max_attempts
                            && !(1..=64).contains(&ma)
                        {
                            bail!(
                                "desync outbound '{}': adaptive.max_attempts must be 1..=64 (got {ma})",
                                ob.tag
                            );
                        }
                        if let Some(mc) = ad.max_concurrent
                            && !(1..=64).contains(&mc)
                        {
                            bail!(
                                "desync outbound '{}': adaptive.max_concurrent must be 1..=64 (got {mc})",
                                ob.tag
                            );
                        }
                        if let Some(me) = ad.max_entries
                            && !(1..=16384).contains(&me)
                        {
                            bail!(
                                "desync outbound '{}': adaptive.max_entries must be 1..=16384 (got {me})",
                                ob.tag
                            );
                        }
                    }
                }
                other => {
                    bail!("unsupported outbound type '{}' (tag '{}')", other, ob.tag);
                }
            }
            if let Some(mux) = &ob.multiplex
                && mux.enabled
            {
                if !matches!(
                    ob.outbound_type.as_str(),
                    "vless" | "vmess" | "trojan" | "shadowsocks"
                ) {
                    bail!(
                        "outbound '{}' ({}) does not support multiplex",
                        ob.tag,
                        ob.outbound_type
                    );
                }
                if let Some(proto) = mux
                    .protocol
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !matches!(
                        proto.to_ascii_lowercase().as_str(),
                        "h2mux" | "smux" | "yamux"
                    )
                {
                    bail!(
                        "outbound '{}' unsupported multiplex protocol '{}' (expected h2mux, smux, or yamux)",
                        ob.tag,
                        proto
                    );
                }
                if mux.brutal.as_ref().is_some_and(|b| b.enabled) {
                    bail!(
                        "outbound '{}' multiplex.brutal requires kernel TCP Brutal module and is not supported",
                        ob.tag
                    );
                }
                if mux.max_streams.unwrap_or(0) > 0
                    && (mux.max_connections.unwrap_or(0) > 0 || mux.min_streams.unwrap_or(0) > 0)
                {
                    bail!(
                        "outbound '{}' multiplex cannot combine max_streams with max_connections or min_streams",
                        ob.tag
                    );
                }
            }
        }

        for ep in &self.endpoints {
            if ep.tag.is_empty() {
                bail!("endpoint of type '{}' has empty tag", ep.endpoint_type);
            }
            if !outbound_tags.insert(ep.tag.as_str()) {
                bail!("duplicate outbound/endpoint tag '{}'", ep.tag);
            }
            validate_endpoint_config(ep)?;
        }

        // Verify group members, detour targets, unsupported QUIC/raw-UDP detours,
        // and reject any cycles across the combined group + detour graph (H13).
        let mut dep_edges: HashMap<&str, Vec<&str>> = HashMap::new();
        for ob in &self.outbounds {
            let mut edges = Vec::new();
            if matches!(
                ob.outbound_type.as_str(),
                "selector" | "urltest" | "fallback"
            ) {
                for m in &ob.outbounds {
                    if !outbound_tags.contains(m.as_str()) {
                        bail!(
                            "group outbound '{}' references unknown outbound '{}'",
                            ob.tag,
                            m
                        );
                    }
                    edges.push(m.as_str());
                }
                if let Some(def) = &ob.default
                    && !ob.outbounds.iter().any(|x| x == def)
                {
                    bail!("group '{}' default '{}' not in outbounds list", ob.tag, def);
                }
            }
            if let Some(detour) = ob
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !outbound_tags.contains(detour) {
                    bail!(
                        "outbound '{}' detour references unknown outbound '{}'",
                        ob.tag,
                        detour
                    );
                }
                let mieru_udp = ob.outbound_type == "mieru"
                    && ob
                        .transport
                        .as_ref()
                        .and_then(|t| t.as_name())
                        .is_some_and(|n| n.eq_ignore_ascii_case("udp"));
                let masque_h3 =
                    ob.outbound_type == "masque" && !ob.to_endpoint_config().masque_uses_h2();
                if matches!(
                    ob.outbound_type.as_str(),
                    "hysteria2"
                        | "tuic"
                        | "wireguard"
                        | "awg"
                        | "desync"
                        | "selector"
                        | "urltest"
                        | "fallback"
                        | "block"
                ) || (ob.outbound_type == "naive" && ob.quic)
                    || mieru_udp
                    || masque_h3
                {
                    bail!(
                        "outbound '{}' ({}) does not support detour '{}'",
                        ob.tag,
                        ob.outbound_type,
                        detour
                    );
                }
                edges.push(detour);
            }
            if ob.outbound_type == "desync"
                && let Some(fb) = ob
                    .desync_fallback
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                if !outbound_tags.contains(fb) {
                    bail!(
                        "desync outbound '{}' desync_fallback references unknown outbound '{}'",
                        ob.tag,
                        fb
                    );
                }
                if fb == ob.tag {
                    bail!(
                        "desync outbound '{}' cannot reference itself as desync_fallback",
                        ob.tag
                    );
                }
                edges.push(fb);
            }
            if !edges.is_empty() {
                dep_edges.insert(ob.tag.as_str(), edges);
            }
        }
        for ep in &self.endpoints {
            if let Some(detour) = ep
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !outbound_tags.contains(detour) {
                    bail!(
                        "endpoint '{}' detour references unknown outbound '{}'",
                        ep.tag,
                        detour
                    );
                }
                if ep.endpoint_type != "masque" || !ep.masque_uses_h2() {
                    bail!(
                        "endpoint '{}' ({}) does not support detour '{}' (only MASQUE HTTP/2 supports detour)",
                        ep.tag,
                        ep.endpoint_type,
                        detour
                    );
                }
                dep_edges.insert(ep.tag.as_str(), vec![detour]);
            }
        }
        // DFS cycle check over combined group + detour graph (0=unvisited, 1=visiting, 2=done)
        let mut color: HashMap<&str, u8> = HashMap::new();
        for &start in dep_edges.keys() {
            if color.get(start).copied().unwrap_or(0) != 0 {
                continue;
            }
            let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
            color.insert(start, 1);
            while let Some((node, idx)) = stack.last_mut() {
                let members = dep_edges.get(*node).map(Vec::as_slice).unwrap_or(&[]);
                if *idx < members.len() {
                    let next = members[*idx];
                    *idx += 1;
                    if dep_edges.contains_key(next) {
                        match color.get(next).copied().unwrap_or(0) {
                            1 => bail!("outbound dependency cycle detected involving '{next}'"),
                            0 => {
                                color.insert(next, 1);
                                stack.push((next, 0));
                            }
                            _ => {}
                        }
                    }
                } else {
                    color.insert(*node, 2);
                    stack.pop();
                }
            }
        }

        let mut dns_server_tags: HashSet<&str> = HashSet::new();
        let mut forwarding_dns_tags: HashSet<&str> = HashSet::new();
        if let Some(dns) = &self.dns {
            for srv in &dns.servers {
                let tag = srv.tag.trim();
                if !tag.is_empty() {
                    if !dns_server_tags.insert(tag) {
                        bail!("duplicate dns server tag '{tag}'");
                    }
                    if !srv.is_fakeip_server() && !srv.is_rcode_server() {
                        forwarding_dns_tags.insert(tag);
                    }
                }
                if let Some(detour) = srv
                    .detour
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let is_quic_dns = srv
                        .server_type
                        .as_deref()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .is_some_and(|t| matches!(t.as_str(), "quic" | "doq" | "h3" | "doh3"))
                        || srv
                            .address
                            .as_deref()
                            .or(srv.server.as_deref())
                            .map(str::trim)
                            .is_some_and(|a| {
                                let low = a.to_ascii_lowercase();
                                low.starts_with("quic://") || low.starts_with("h3://")
                            });
                    if is_quic_dns {
                        bail!(
                            "dns server '{}' (DoQ/DoH3) does not support detour",
                            srv.tag
                        );
                    }
                    if !outbound_tags.contains(detour) {
                        bail!(
                            "dns server '{}' detour references unknown outbound '{}'",
                            srv.tag,
                            detour
                        );
                    }
                }
                if let Some(cs) = srv
                    .client_subnet
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parse_ip_or_cidr(cs).map_err(|e| {
                        anyhow::anyhow!(
                            "dns server '{}' invalid client_subnet '{cs}': {e}",
                            srv.tag
                        )
                    })?;
                }
            }
            if let Some(cs) = dns
                .client_subnet
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parse_ip_or_cidr(cs)
                    .map_err(|e| anyhow::anyhow!("dns.client_subnet '{cs}' invalid: {e}"))?;
            }
            for rule in &dns.rules {
                if let Some(cs) = rule
                    .client_subnet
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parse_ip_or_cidr(cs).map_err(|e| {
                        anyhow::anyhow!("dns rule invalid client_subnet '{cs}': {e}")
                    })?;
                }
            }
            if !dns.servers.is_empty() {
                if let Some(fin) = dns
                    .final_server
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !dns_server_tags.contains(fin)
                {
                    bail!("dns.final references unknown dns server '{}'", fin);
                }
                for rule in &dns.rules {
                    if let Some(srv) = rule
                        .server
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && !dns_server_tags.contains(srv)
                    {
                        bail!("dns rule references unknown dns server '{}'", srv);
                    }
                }
            }
        }

        for ob in &self.outbounds {
            if let Some(dr_tag) = ob.domain_resolver.as_ref().and_then(|r| r.server()) {
                if !dns_server_tags.contains(dr_tag) {
                    bail!(
                        "outbound '{}' domain_resolver references unknown dns server '{}'",
                        ob.tag,
                        dr_tag
                    );
                }
                if !forwarding_dns_tags.contains(dr_tag) {
                    bail!(
                        "outbound '{}' domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                        ob.tag,
                        dr_tag
                    );
                }
            }
        }
        for ep in &self.endpoints {
            if let Some(dr_tag) = ep.domain_resolver.as_ref().and_then(|r| r.server()) {
                if !dns_server_tags.contains(dr_tag) {
                    bail!(
                        "endpoint '{}' domain_resolver references unknown dns server '{}'",
                        ep.tag,
                        dr_tag
                    );
                }
                if !forwarding_dns_tags.contains(dr_tag) {
                    bail!(
                        "endpoint '{}' domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                        ep.tag,
                        dr_tag
                    );
                }
            }
        }
        if let Some(dr_tag) = self
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref())
            .and_then(|r| r.server())
        {
            if !dns_server_tags.contains(dr_tag) {
                bail!(
                    "route.default_domain_resolver references unknown dns server '{}'",
                    dr_tag
                );
            }
            if !forwarding_dns_tags.contains(dr_tag) {
                bail!(
                    "route.default_domain_resolver '{}' must reference a forwarding DNS server (not fakeip/rcode)",
                    dr_tag
                );
            }
        }

        let mut inbound_tags = HashSet::new();
        for ib in &self.inbounds {
            if !ib.tag.is_empty() && !inbound_tags.insert(ib.tag.as_str()) {
                bail!("duplicate inbound tag '{}'", ib.tag);
            }
            match ib.inbound_type.as_str() {
                "socks" | "socks5" | "http" | "mixed" | "tproxy" | "redirect" => {
                    if ib.listen_port.unwrap_or(0) == 0 {
                        bail!(
                            "inbound '{}' ({}) missing listen_port",
                            ib.tag,
                            ib.inbound_type
                        );
                    }
                }
                "tun" => {}
                other => {
                    bail!("unsupported inbound type '{}' (tag '{}')", other, ib.tag);
                }
            }
        }

        if let Some(route) = &self.route {
            if let Some(fin) = &route.final_outbound
                && !outbound_tags.contains(fin.as_str())
            {
                bail!("route.final references unknown outbound '{}'", fin);
            }
            for rule in &route.rules {
                if let Some(ob) = &rule.outbound
                    && !outbound_tags.contains(ob.as_str())
                {
                    bail!("route rule references unknown outbound '{}'", ob);
                }
            }
        }

        if let Some(mux) = &self.tun_mux {
            for ch in &mux.channels {
                if ch.name.is_empty() || ch.interface_name.is_empty() {
                    bail!("tun_mux channel requires non-empty name and interface_name");
                }
                if !ch.outbound.is_empty() && !outbound_tags.contains(ch.outbound.as_str()) {
                    bail!(
                        "tun_mux channel '{}' references unknown outbound '{}'",
                        ch.name,
                        ch.outbound
                    );
                }
            }
        }

        Ok(())
    }
}

/// Validates FiniteProto v2 outbound credentials and optional HTTP method mode.
pub fn validate_finiteproto_v2_fields(
    tag: &str,
    client_id: &str,
    secret_hex: &str,
    method: Option<&str>,
) -> Result<()> {
    let cid = client_id.trim();
    if cid.is_empty() || cid.len() > 63 {
        bail!(
            "finiteproto outbound '{}' requires non-empty client_id (1..=63 bytes)",
            tag
        );
    }
    if cid.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        bail!(
            "finiteproto outbound '{}' client_id contains forbidden whitespace, control, or ':' character",
            tag
        );
    }
    let sec = secret_hex.trim();
    if sec.len() != 64 {
        bail!(
            "finiteproto outbound '{}' requires 64-hex secret (v2 credentials)",
            tag
        );
    }
    let mut nonzero = 0u8;
    let bytes = sec.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => bail!(
                "finiteproto outbound '{}' secret contains non-hex character",
                tag
            ),
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => bail!(
                "finiteproto outbound '{}' secret contains non-hex character",
                tag
            ),
        };
        nonzero |= (hi << 4) | lo;
    }
    if nonzero == 0 {
        bail!("finiteproto outbound '{}' secret must not be all-zero", tag);
    }
    if let Some(m) = method.map(str::trim).filter(|s| !s.is_empty()) {
        match m.to_ascii_lowercase().as_str() {
            "auto" | "post" | "get" | "head_get" | "head+get" | "head-get" | "head" | "options"
            | "delete" | "put" => {}
            other => bail!(
                "finiteproto outbound '{}' unsupported method '{}' (expected auto|post|get|head_get|head|options|delete|put)",
                tag,
                other
            ),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_singbox_style_config() {
        let raw = r#"{
            "log": {"level": "info"},
            "inbounds": [
                {"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080}
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "proxy", "outbounds": ["direct", "block"], "default": "direct"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ".example.com", "outbound": "direct"},
                    {"domain_suffix": ["a.org", "b.org"], "port": [80, 443], "outbound": "proxy"}
                ],
                "final": "proxy"
            },
            "experimental": {
                "clash_api": {"external_controller": "127.0.0.1:9090"}
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.outbounds.len(), 3);
        assert_eq!(
            cfg.route.as_ref().unwrap().rules[0].domain_suffix.0,
            vec![".example.com"]
        );
        assert_eq!(cfg.route.as_ref().unwrap().rules[1].port.0, vec![80, 443]);
    }

    #[test]
    fn rejects_cyclic_selector_groups() {
        let raw = r#"{
            "outbounds": [
                {"type": "selector", "tag": "g1", "outbounds": ["g2"]},
                {"type": "selector", "tag": "g2", "outbounds": ["g1"]}
            ]
        }"#;
        let err = Config::from_json_str(raw).unwrap_err().to_string();
        assert!(err.contains("cycle"), "expected cycle error, got: {err}");
    }

    #[test]
    fn validates_naive_and_mieru_configs() {
        let valid = r#"{
            "outbounds": [
                {
                    "type": "naive", "tag": "n-h2",
                    "server": "example.com", "server_port": 443,
                    "username": "u", "password": "p",
                    "extra_headers": {"User-Agent": "Custom"},
                    "insecure_concurrency": 2
                },
                {
                    "type": "naive", "tag": "n-h3",
                    "server": "example.com", "server_port": 443,
                    "quic": true, "quic_congestion_control": "bbr"
                },
                {
                    "type": "mieru", "tag": "m-tcp",
                    "server": "example.com", "server_port": 8443,
                    "transport": "TCP", "username": "alice", "password": "secret",
                    "multiplexing": "MULTIPLEXING_HIGH"
                },
                {
                    "type": "mieru", "tag": "m-udp-range",
                    "server": "example.com", "port-range": "2000-2010",
                    "transport": "UDP", "username": "alice", "password": "secret",
                    "mtu": 1400
                },
                {
                    "type": "mieru", "tag": "m-udp-server-ports",
                    "server": "example.com", "server_ports": ["10072-10074", "10080"],
                    "transport": "UDP", "username": "alice", "password": "secret"
                },
                {
                    "type": "mieru", "tag": "m-tcp-mixed-ports",
                    "server": "example.com", "server_port": 10071, "server_ports": ["10072:10074"],
                    "transport": "TCP", "username": "alice", "password": "secret"
                }
            ]
        }"#;
        let cfg = Config::from_json_str(valid).unwrap();
        assert_eq!(cfg.outbounds.len(), 6);
        assert_eq!(cfg.outbounds[3].port_range.as_deref(), Some("2000-2010"));
        assert_eq!(
            cfg.outbounds[4].server_ports.0,
            vec!["10072-10074".to_string(), "10080".to_string()]
        );
        assert_eq!(cfg.outbounds[5].server_port, Some(10071));
        assert_eq!(
            cfg.outbounds[5].server_ports.0,
            vec!["10072:10074".to_string()]
        );

        // Invalid: mieru with both port and port_range
        let both_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad",
                "server": "example.com", "server_port": 8443, "port_range": "2000-2010",
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(both_ports).is_err());

        // Invalid: mieru with bad server_ports item or combining port_range + server_ports
        let bad_server_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad-sp",
                "server": "example.com", "server_ports": ["10074-10072"],
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_server_ports).is_err());

        let range_and_server_ports = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad-combo",
                "server": "example.com", "port_range": "2000-2010", "server_ports": ["3000-3005"],
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(range_and_server_ports).is_err());

        // Invalid: mieru with reversed port_range
        let bad_range = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad2",
                "server": "example.com", "port_range": "2010-2000",
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_range).is_err());

        // Invalid: mieru with non-TCP/UDP transport
        let bad_transport = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-bad3",
                "server": "example.com", "server_port": 8443,
                "transport": "QUIC", "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(bad_transport).is_err());

        // Invalid: naive missing server_port
        let bad_naive = r#"{
            "outbounds": [{
                "type": "naive", "tag": "n-bad",
                "server": "example.com"
            }]
        }"#;
        assert!(Config::from_json_str(bad_naive).is_err());

        // Valid: mieru with server_port and empty port_range "", plus colon range
        let empty_range = r#"{
            "outbounds": [
                {
                    "type": "mieru", "tag": "m-empty-range",
                    "server": "example.com", "server_port": 8443, "port_range": "  ",
                    "username": "alice", "password": "secret"
                },
                {
                    "type": "mieru", "tag": "m-colon-range",
                    "server": "example.com", "port_range": "2000:2010",
                    "username": "alice", "password": "secret"
                }
            ]
        }"#;
        assert!(Config::from_json_str(empty_range).is_ok());

        // Invalid: mieru with username > 64 bytes or object transport
        let long_user = format!(
            r#"{{"outbounds":[{{"type":"mieru","tag":"m-u","server":"example.com","server_port":8443,"username":"{}","password":"s"}}]}}"#,
            "a".repeat(65)
        );
        assert!(Config::from_json_str(&long_user).is_err());

        let obj_transport = r#"{
            "outbounds": [{
                "type": "mieru", "tag": "m-obj-t",
                "server": "example.com", "server_port": 8443,
                "transport": {"type": "TCP"},
                "username": "alice", "password": "secret"
            }]
        }"#;
        assert!(Config::from_json_str(obj_transport).is_err());

        // Invalid: naive forbidden hop-by-hop / Naive-managed / CRLF extra_headers
        for bad_hdrs in [
            r#"{"Connection": "keep-alive"}"#,
            r#"{"Host": "evil.example"}"#,
            r#"{"Padding": "override"}"#,
            r#"{"Proxy-Authorization": "Basic abc"}"#,
            r#"{"X-Test": "ok\r\nInjected: 1"}"#,
            r#"{"X-Test": "trailing-lf\n"}"#,
            r#"{"Bad Name": "val"}"#,
        ] {
            let raw = format!(
                r#"{{"outbounds":[{{"type":"naive","tag":"n-hdr","server":"example.com","server_port":443,"extra_headers":{bad_hdrs}}}]}}"#
            );
            assert!(
                Config::from_json_str(&raw).is_err(),
                "expected invalid extra_headers to fail: {bad_hdrs}"
            );
        }

        // Invalid: vless with string transport instead of transport object
        let bad_vless_tr = r#"{
            "outbounds": [{
                "type": "vless", "tag": "v-bad-tr",
                "server": "example.com", "server_port": 443,
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "transport": "xhttp"
            }]
        }"#;
        assert!(Config::from_json_str(bad_vless_tr).is_err());
    }

    #[test]
    fn validates_new_outbounds_detour_cycles_and_dns_query_types() {
        let valid = r#"{
            "dns": {
                "servers": [
                    {"tag": "cf", "type": "https", "server": "1.1.1.1", "detour": "proxy"},
                    {"tag": "fip", "type": "fakeip"}
                ],
                "rules": [
                    {"query_type": ["A", 28], "server": "fip"}
                ],
                "final": "cf"
            },
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "socks", "tag": "hop", "server": "127.0.0.1", "server_port": 1080, "version": "5"},
                {"type": "http", "tag": "http-out", "server": "127.0.0.1", "server_port": 8080, "detour": "hop"},
                {"type": "trojan", "tag": "tj", "server": "example.com", "server_port": 443, "password": "pw", "detour": "hop"},
                {"type": "anytls", "tag": "atls", "server": "example.com", "server_port": 443, "password": "pw", "detour": "hop"},
                {"type": "fallback", "tag": "proxy", "outbounds": ["tj", "atls", "http-out"]}
            ]
        }"#;
        let cfg = Config::from_json_str(valid).unwrap();
        assert_eq!(
            cfg.dns.as_ref().unwrap().rules[0].query_type.0,
            vec!["A", "28"]
        );

        // Detour cycle must be rejected
        let detour_cycle = r#"{
            "outbounds": [
                {"type": "socks", "tag": "a", "server": "127.0.0.1", "server_port": 1080, "detour": "b"},
                {"type": "http", "tag": "b", "server": "127.0.0.1", "server_port": 8080, "detour": "a"}
            ]
        }"#;
        assert!(Config::from_json_str(detour_cycle).is_err());

        // Mixed group + detour cycle must be rejected
        let mixed_cycle = r#"{
            "outbounds": [
                {"type": "socks", "tag": "s1", "server": "127.0.0.1", "server_port": 1080, "detour": "grp"},
                {"type": "fallback", "tag": "grp", "outbounds": ["s1"]}
            ]
        }"#;
        assert!(Config::from_json_str(mixed_cycle).is_err());

        // QUIC outbound with detour must be rejected rather than silently leaking direct
        let hy2_detour = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "hysteria2", "tag": "hy2", "server": "example.com", "server_port": 443, "detour": "direct"}
            ]
        }"#;
        assert!(Config::from_json_str(hy2_detour).is_err());
    }

    #[test]
    fn validates_awg31_wireguard_and_masque_endpoints() {
        let valid_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let raw = format!(
            r#"{{
            "endpoints": [
                {{
                    "type": "awg",
                    "tag": "awg-amsterdam",
                    "address": ["10.10.0.2/32"],
                    "private_key": "{valid_key}",
                    "mtu": 1408,
                    "jc": 4, "jmin": 40, "jmax": 70,
                    "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                    "h1": "100-200", "h2": "300-400", "h3": 500, "h4": "600",
                    "i1": "<b 0xde>", "i2": "<r 20>", "i3": "<c>", "i4": "<t>", "i5": "<wt 100>",
                    "header_protection_key": "{valid_key}",
                    "content_padding_addition": "32-64",
                    "random_trailers": true,
                    "disable_cookies": true,
                    "rekey_after_time": "120-150",
                    "useIntegratedTun": false,
                    "peers": [
                        {{
                            "address": "vpn.example.com",
                            "port": 51820,
                            "public_key": "{valid_key}",
                            "preshared_key": "{valid_key}",
                            "allowed_ips": ["0.0.0.0/0"],
                            "persistent_keepalive_interval": "20-30"
                        }}
                    ]
                }},
                {{
                    "type": "masque",
                    "tag": "warp-h3",
                    "endpoint_v4": "162.159.198.1",
                    "ipv4": "172.16.0.2",
                    "transport": "h3"
                }},
                {{
                    "type": "masque",
                    "tag": "warp-h2",
                    "server": "162.159.198.2",
                    "server_port": 443,
                    "transport": "h2",
                    "detour": "direct"
                }}
            ],
            "outbounds": [
                {{"type": "direct", "tag": "direct"}},
                {{"type": "selector", "tag": "proxy", "outbounds": ["awg-amsterdam", "warp-h3", "warp-h2"]}}
            ],
            "route": {{"final": "awg-amsterdam"}}
        }}"#
        );
        let cfg = Config::from_json_str(&raw).unwrap();
        assert_eq!(cfg.endpoints.len(), 3);
        assert!(cfg.endpoints[0].random_trailers);
        assert!(cfg.endpoints[0].disable_cookies);
        assert_eq!(cfg.endpoints[0].h1, Some(UintRangeField::range(100, 200)));
        assert!(!cfg.endpoints[1].masque_uses_h2());
        assert!(cfg.endpoints[2].masque_uses_h2());

        // header_protection_key with s1 < 12 must be rejected
        let bad_hpk = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg", "tag": "bad-hpk", "address": ["10.0.0.2/32"],
                "private_key": "{valid_key}",
                "s1": 11, "s2": 12, "s3": 12, "s4": 12,
                "header_protection_key": "{valid_key}",
                "peers": [{{"address": "1.2.3.4", "port": 51820, "public_key": "{valid_key}"}}]
            }}]
        }}"#
        );
        assert!(Config::from_json_str(&bad_hpk).is_err());

        // Overlapping h1 / h2 must be rejected
        let overlap_h = format!(
            r#"{{
            "endpoints": [{{
                "type": "awg", "tag": "bad-h", "address": ["10.0.0.2/32"],
                "private_key": "{valid_key}",
                "h1": "100-200", "h2": "200-300",
                "peers": [{{"address": "1.2.3.4", "port": 51820, "public_key": "{valid_key}"}}]
            }}]
        }}"#
        );
        assert!(Config::from_json_str(&overlap_h).is_err());

        // MASQUE H3 with detour must be rejected
        let bad_masque_detour = r#"{
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "endpoints": [{"type": "masque", "tag": "m-h3", "server": "162.159.198.1", "transport": "h3", "detour": "direct"}]
        }"#;
        assert!(Config::from_json_str(bad_masque_detour).is_err());
    }
}
